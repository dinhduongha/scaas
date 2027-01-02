// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {SdkGasConfPqzBase} from "./SdkGasConfPqz.t.sol";
import {SdkGasConfPqzSecondBase} from "./SdkGasConfPqzSecond.t.sol";
import {SdkGasPqzBase} from "./SdkGasConfidential.t.sol";
import {SdkGasMetered} from "./SdkGasMeter.sol";
import {SdkGasRows} from "./SdkGasOps.sol";
import {nid} from "../helpers/Ids.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IPqzToken} from "../../src/pqz/IPqzToken.sol";
import {PqzCore} from "../../src/pqz/PqzCore.sol";
import {PqzSet} from "../../src/pqz/PqzSet.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {UACall} from "../ua/UACall.sol";

/// The setting of a debit's rows on an `OFFCHAIN` token (the plan's Task 15, `path=offchain`): the check of the verifier's verdict, one
/// native signature, in the precompile's place. That check is in the row: the SDK adds what a verifier of another kind costs over a
/// native one, its verify row, a difference too. The precompile's address is code that stops at once, so no call here makes one.
///
/// The record keeps the proof sent in the call (`PROOF`) or its hash alone (`HASH`), and then the call carries no proof. With the proof in
/// the call the transaction stands on its calldata's floor (EIP-7976), so every row is the meter's. The names end in `_offchain`,
/// `_hash` after it and `_opening` last, a token that carries openings. Two of the four tokens of a kind: the plain one and the
/// regulated wrapper, the dearest of the four in every row of the precompile's. UNAUDITED.
abstract contract SdkGasPqzOff is SdkGasConfPqzBase, SdkGasMetered {
    function _sgUaPrep(address c) internal virtual override(SdkGasRows, SdkGasPqzBase) {
        super._sgUaPrep(c);
    }

    function _sgPinned() internal view virtual override(SdkGasRows, SdkGasConfPqzBase) returns (bool) {
        return super._sgPinned();
    }

    function _sgPaidPrep(uint256 legs, uint256 fee) internal virtual override(SdkGasRows, SdkGasConfPqzBase) {
        super._sgPaidPrep(legs, fee);
    }

    function _offOn(uint8 carry, bool openings) internal {
        vA = nid(vm.addr(VKEY));
        (vMode, vUA, vOwnKey, vOpening, pCarry) = (PqzCore.OFFCHAIN, vA, true, openings, carry);
        pTag = string.concat("_offchain", carry == PqzCore.CARRY_HASH ? "_hash" : "", openings ? "_opening" : "");
    }

    function _measure(string memory key, address c, bytes memory cd)
        internal
        virtual
        override(SdkGasRows)
        returns (uint256)
    {
        return _measureMetered(key, c, cd);
    }

    function _pStandIns(string memory op) internal virtual override {
        super._pStandIns(op);
        vm.etch(PQZ, hex"fe");
        // op 1's greatest proof with openings, the auditor on (`PqzThreeKeysGas.t.sol`)
        if (vOpening && keccak256(bytes(op)) == keccak256("TRANSFER")) pProof = new bytes(61_276);
        if (pCarry == PqzCore.CARRY_HASH) pProof = "";
    }
}

/// The debits without a second auditor.
contract SdkGasConfPqzOffchainTest is SdkGasPqzOff {
    function _singles(bool dearest) internal {
        if (dearest) _pAttest();
        (address t, string memory v) = _pToken(dearest, dearest);
        bytes32 from = _sgFrom();
        _pStandIns("TRANSFER");
        _both("pqz", string.concat("mtxConfidentialTransferSingle", pTag), v, t, from, _pSingle);
        _both("pqz", string.concat("mtxConfidentialTransferSingleCompact", pTag), v, t, from, _pSingleCompact);
    }

    function test_sdkGas_pqzOffchainDebit() public {
        _offOn(0, false);
        _pDebitRows(false, false);
    }

    function test_sdkGas_pqzOffchainOpening() public {
        _offOn(0, true);
        _singles(false);
    }

    function test_sdkGas_pqzOffchainMulti() public {
        _offOn(0, false);
        _pMultiRows(false, false, false);
    }

    function test_sdkGas_pqzOffchainMultiCompact() public {
        _offOn(0, false);
        _pMultiRows(true, false, false);
    }

    function test_sdkGas_pqzOffchainDebitDearest() public {
        _offOn(0, false);
        _pDebitRows(true, true);
    }

    function test_sdkGas_pqzOffchainOpeningDearest() public {
        _offOn(0, true);
        _singles(true);
    }

    function test_sdkGas_pqzOffchainMultiDearest() public {
        _offOn(0, false);
        _pMultiRows(false, true, true);
    }

    function test_sdkGas_pqzOffchainMultiCompactDearest() public {
        _offOn(0, false);
        _pMultiRows(true, true, true);
    }

    function test_sdkGas_pqzOffchainPaidLegs() public {
        _offOn(0, false);
        _pPaidLegs(false, false);
    }

    function test_sdkGas_pqzOffchainPaidLegsCompact() public {
        _offOn(0, false);
        _pPaidLegs(true, false);
    }

    function test_sdkGas_pqzOffchainDebitHash() public {
        _offOn(1, false);
        _pDebitRows(false, false);
    }

    function test_sdkGas_pqzOffchainOpeningHash() public {
        _offOn(1, true);
        _singles(false);
    }

    function test_sdkGas_pqzOffchainMultiHash() public {
        _offOn(1, false);
        _pMultiRows(false, false, false);
    }

    function test_sdkGas_pqzOffchainMultiCompactHash() public {
        _offOn(1, false);
        _pMultiRows(true, false, false);
    }

    function test_sdkGas_pqzOffchainDebitHashDearest() public {
        _offOn(1, false);
        _pDebitRows(true, true);
    }

    function test_sdkGas_pqzOffchainOpeningHashDearest() public {
        _offOn(1, true);
        _singles(true);
    }

    function test_sdkGas_pqzOffchainMultiHashDearest() public {
        _offOn(1, false);
        _pMultiRows(false, true, true);
    }

    function test_sdkGas_pqzOffchainMultiCompactHashDearest() public {
        _offOn(1, false);
        _pMultiRows(true, true, true);
    }

    function test_sdkGas_pqzOffchainPaidLegsHash() public {
        _offOn(1, false);
        _pPaidLegs(false, false);
    }

    function test_sdkGas_pqzOffchainPaidLegsCompactHash() public {
        _offOn(1, false);
        _pPaidLegs(true, false);
    }
}

/// The transfer with a second auditor C.
contract SdkGasConfPqzSecondOffchainTest is SdkGasConfPqzSecondBase, SdkGasPqzOff {
    function _sgUaPrep(address c) internal override(SdkGasPqzBase, SdkGasPqzOff) {
        super._sgUaPrep(c);
    }

    function _sgPinned() internal view override(SdkGasConfPqzBase, SdkGasPqzOff) returns (bool) {
        return super._sgPinned();
    }

    function _sgPaidPrep(uint256 legs, uint256 fee) internal override(SdkGasConfPqzBase, SdkGasPqzOff) {
        super._sgPaidPrep(legs, fee);
    }

    function setUp() public override(SdkGasConfPqzSecondBase, SdkGasConfPqzBase) {
        super.setUp();
    }

    function _fixtureSka() internal view override(SdkGasConfPqzSecondBase, SdkGasConfPqzBase) returns (address) {
        return super._fixtureSka();
    }

    function _pKeys(address t) internal override(SdkGasConfPqzSecondBase, SdkGasConfPqzBase) {
        super._pKeys(t);
    }

    function _pStandIns(string memory op) internal override(SdkGasConfPqzSecondBase, SdkGasPqzOff) {
        super._pStandIns(op);
    }

    function _measure(string memory key, address c, bytes memory cd)
        internal
        override(SdkGasRows, SdkGasPqzOff)
        returns (uint256)
    {
        return super._measure(key, c, cd);
    }

    function test_sdkGas_pqzSecondOffchainBoth() public {
        _offOn(0, false);
        _cRows(FULL, true, false, false);
    }

    function test_sdkGas_pqzSecondOffchainBothDearest() public {
        _offOn(0, false);
        _cRows(FULL, true, true, true);
    }

    function test_sdkGas_pqzSecondOffchainAlone() public {
        _offOn(0, false);
        _cRows(FULL, false, false, false);
    }

    function test_sdkGas_pqzSecondOffchainAloneDearest() public {
        _offOn(0, false);
        _cRows(FULL, false, true, true);
    }

    function test_sdkGas_pqzSecondOffchainCommitBoth() public {
        _offOn(0, false);
        _cRows(HASH, true, false, false);
    }

    function test_sdkGas_pqzSecondOffchainCommitBothDearest() public {
        _offOn(0, false);
        _cRows(HASH, true, true, true);
    }

    function test_sdkGas_pqzSecondOffchainCommitAlone() public {
        _offOn(0, false);
        _cRows(HASH, false, false, false);
    }

    function test_sdkGas_pqzSecondOffchainCommitAloneDearest() public {
        _offOn(0, false);
        _cRows(HASH, false, true, true);
    }

    function test_sdkGas_pqzSecondOffchainOpeningBoth() public {
        _offOn(0, true);
        _cRows(FULL, true, false, false);
    }

    function test_sdkGas_pqzSecondOffchainOpeningBothDearest() public {
        _offOn(0, true);
        _cRows(FULL, true, true, true);
    }

    function test_sdkGas_pqzSecondOffchainOpeningAlone() public {
        _offOn(0, true);
        _cRows(FULL, false, false, false);
    }

    function test_sdkGas_pqzSecondOffchainOpeningAloneDearest() public {
        _offOn(0, true);
        _cRows(FULL, false, true, true);
    }

    function test_sdkGas_pqzSecondOffchainOpeningCommitBoth() public {
        _offOn(0, true);
        _cRows(HASH, true, false, false);
    }

    function test_sdkGas_pqzSecondOffchainOpeningCommitBothDearest() public {
        _offOn(0, true);
        _cRows(HASH, true, true, true);
    }

    function test_sdkGas_pqzSecondOffchainOpeningCommitAlone() public {
        _offOn(0, true);
        _cRows(HASH, false, false, false);
    }

    function test_sdkGas_pqzSecondOffchainOpeningCommitAloneDearest() public {
        _offOn(0, true);
        _cRows(HASH, false, true, true);
    }

    function test_sdkGas_pqzSecondOffchainBothHash() public {
        _offOn(1, false);
        _cRows(FULL, true, false, false);
    }

    function test_sdkGas_pqzSecondOffchainBothHashDearest() public {
        _offOn(1, false);
        _cRows(FULL, true, true, true);
    }

    function test_sdkGas_pqzSecondOffchainAloneHash() public {
        _offOn(1, false);
        _cRows(FULL, false, false, false);
    }

    function test_sdkGas_pqzSecondOffchainAloneHashDearest() public {
        _offOn(1, false);
        _cRows(FULL, false, true, true);
    }

    function test_sdkGas_pqzSecondOffchainCommitBothHash() public {
        _offOn(1, false);
        _cRows(HASH, true, false, false);
    }

    function test_sdkGas_pqzSecondOffchainCommitBothHashDearest() public {
        _offOn(1, false);
        _cRows(HASH, true, true, true);
    }

    function test_sdkGas_pqzSecondOffchainCommitAloneHash() public {
        _offOn(1, false);
        _cRows(HASH, false, false, false);
    }

    function test_sdkGas_pqzSecondOffchainCommitAloneHashDearest() public {
        _offOn(1, false);
        _cRows(HASH, false, true, true);
    }

    function test_sdkGas_pqzSecondOffchainOpeningBothHash() public {
        _offOn(1, true);
        _cRows(FULL, true, false, false);
    }

    function test_sdkGas_pqzSecondOffchainOpeningBothHashDearest() public {
        _offOn(1, true);
        _cRows(FULL, true, true, true);
    }

    function test_sdkGas_pqzSecondOffchainOpeningAloneHash() public {
        _offOn(1, true);
        _cRows(FULL, false, false, false);
    }

    function test_sdkGas_pqzSecondOffchainOpeningAloneHashDearest() public {
        _offOn(1, true);
        _cRows(FULL, false, true, true);
    }

    function test_sdkGas_pqzSecondOffchainOpeningCommitBothHash() public {
        _offOn(1, true);
        _cRows(HASH, true, false, false);
    }

    function test_sdkGas_pqzSecondOffchainOpeningCommitBothHashDearest() public {
        _offOn(1, true);
        _cRows(HASH, true, true, true);
    }

    function test_sdkGas_pqzSecondOffchainOpeningCommitAloneHash() public {
        _offOn(1, true);
        _cRows(HASH, false, false, false);
    }

    function test_sdkGas_pqzSecondOffchainOpeningCommitAloneHashDearest() public {
        _offOn(1, true);
        _cRows(HASH, false, true, true);
    }
}

/// The holder's signed roll-over of a token that carries openings (`mtxRollOverSigned`, CTR-PQZ-0041), by the count the SDK reads
/// (`entries`): up to `ROLL_MAX` credits rolled, then as many marks on further ones. Measured through `mtxExecute`, a superset of the
/// direct call. The holder's own check is a stand-in at ML-DSA-65's price, which the row loses (`holder_check`).
contract SdkGasPqzRollSignedTest is SdkGasPqzOff {
    function _rollSigned(address, uint256 nonce) internal view returns (bytes memory) {
        uint256 k = _sgN(1);
        uint64 roll = uint64(k < PqzSet.ROLL_MAX ? k : PqzSet.ROLL_MAX);
        uint64[] memory skip = new uint64[](k - roll);
        for (uint256 i; i < skip.length; ++i) {
            skip[i] = uint64(roll + i);
        }
        MetaTxLib.UAEnvelope memory e = _sgE(nonce);
        MetaTxLib.UAMetaTransaction memory u = MetaTxLib.UAMetaTransaction(
            e.from,
            abi.encodeCall(
                IPqzToken.mtxRollOverSigned, (more[3], 0, roll, skip, uint64(block.number + 1000), _pqAuth())
            ),
            e.batch,
            e.nonce,
            e.validUntil,
            e.mode,
            e.relayer,
            e.fee,
            e.feeRecipient
        );
        return abi.encodeCall(tok.mtxExecute, (u, _sgUaSig(tok.mtxDigest(u))));
    }

    function _rows(bool dearest) internal {
        _offOn(0, true);
        if (dearest) _pAttest();
        (address t, string memory v) = _pToken(dearest, dearest);
        uint256 top = PqzSet.ROLL_MAX;
        _pCredits(more[3], 2 * top);
        _pDebited(more[3]);
        tok.mtxPrepareAcc(more[3], 0, 0);
        tok.mtxPrepareAcc(more[3], 0, 1);
        vm.roll(block.number + 64);
        uint256[] memory counts = new uint256[](6);
        (counts[0], counts[1], counts[2]) = (1, top / 4, top / 2);
        (counts[3], counts[4], counts[5]) = (top, top + top / 2, 2 * top);
        _pStandIns("BURN");
        sgLineLoose = true;
        _bothN("pqz", "mtxRollOverSigned", v, t, _sgFrom(), _rollSigned, counts);
        sgLineLoose = false;
    }

    function test_sdkGas_pqzRollSigned() public {
        _rows(false);
    }

    function test_sdkGas_pqzRollSignedDearest() public {
        _rows(true);
    }
}

/// The two registry writes of a holder's key for one token (`setPqzScopedKey`, `storePqzScopedPop`, CTR-UA-0042's scope), with the
/// opening's KEM key and without it: the holder's first record of that token. The `PQZ` precompile is a stand-in at the calibrated
/// `REGISTER` row, the holder's own check one at ML-DSA-65's price, which the first write's row loses (`holder_check`).
contract SdkGasPqzScopedKeyTest is SdkGasPqzOff {
    function _rows(bool openings) internal {
        _offOn(0, openings);
        (address t,) = _pToken(false, false);
        bytes32 ua = _pqzUA(_pk(90), 90);
        SdkGasConfPqzBase._pStandIns("REGISTER");
        IUARegistry.KemKey memory k;
        if (openings) k = UACall.admitted(_blob(uint256(ua), 1568), keccak256(abi.encode(ua)));
        string memory o = openings ? "_opening" : "";
        _measure(
            string.concat("pqz_setPqzScopedKey", o, "_fresh_normal"),
            address(reg),
            abi.encodeCall(
                IUARegistry.setPqzScopedKey,
                (ua, t, 0, _spk(++keySeed), keccak256(pProof), k, type(uint64).max, _pqAuth())
            )
        );
        _measure(
            string.concat("pqz_storePqzScopedPop_fresh_normal", o),
            address(reg),
            abi.encodeCall(IUARegistry.storePqzScopedPop, (ua, t, 0, pProof))
        );
        assertGt(reg.pqzScopedPopOf(ua, t, 0).length, 0, "the proof stored");
    }

    function test_sdkGas_pqzScopedKey() public {
        _rows(false);
    }

    function test_sdkGas_pqzScopedKeyOpening() public {
        _rows(true);
    }
}
