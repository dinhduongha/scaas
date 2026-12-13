// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IFactoryToken} from "../../factory/IFactoryToken.sol";
import {IPqzToken} from "../IPqzToken.sol";
import {IUARegistry} from "../../ua/IUARegistry.sol";
import {MetaTxLib} from "../../common/MetaTxLib.sol";
import {PqzLayer} from "../PqzLayer.sol";
import "./PqzPoolTypes.sol";
import {PqzPoolDepositLib} from "./PqzPoolDepositLib.sol";
import {PqzPoolWithdrawLib} from "./PqzPoolWithdrawLib.sol";
import {PqzPoolExitLib} from "./PqzPoolExitLib.sol";
import {PqzPoolViewLib} from "./PqzPoolViewLib.sol";
import {PqzPoolStmtLib} from "./PqzPoolStmtLib.sol";

/// SIZE SKETCH ONLY (Task 1, never merged): one internal body per pool entry and view, each calling one library
/// function that touches one storage word. UNAUDITED.
abstract contract PqzPoolLayer is PqzLayer {
    function _mtxPoolDepositHiddenBody(IPqzToken.PqzTransferArgs calldata t, PqzPoolDigest calldata commitment, PqzPoolDelivery calldata delivery, bytes calldata proof, IUARegistry.UASig calldata pqzAuth, bytes calldata accHint, IPqzToken.PqzSignedVerdict calldata pqzVerdict) internal {
        PqzPoolDepositLib.f0();
    }

    function _mtxPoolDepositHiddenBody(MetaTxLib.UAEnvelope calldata e, IPqzToken.PqzTransferArgs calldata t, PqzPoolDigest calldata commitment, PqzPoolDelivery calldata delivery, bytes calldata proof, IUARegistry.UASig calldata pqzAuth, bytes calldata accHint, IUARegistry.UASig calldata auth, IPqzToken.PqzSignedVerdict calldata pqzVerdict) internal {
        PqzPoolDepositLib.f1();
    }

    function _mtxPoolDepositCompleteBody(PqzPoolNoteIn calldata n, bytes calldata proof, IPqzToken.PqzSignedVerdict calldata pqzVerdict) internal {
        PqzPoolDepositLib.f2();
    }

    function _mtxPoolDepositPublicBody(PqzPoolPublicDeposit calldata d, IUARegistry.UASig calldata poolAuth) internal {
        PqzPoolDepositLib.f3();
    }

    function _mtxPoolWithdrawBody(PqzPoolWithdraw calldata w, bytes calldata proof, IPqzToken.PqzSignedVerdict calldata pqzVerdict) internal {
        PqzPoolWithdrawLib.f4();
    }

    function _mtxPoolWithdrawHiddenBody(PqzPoolWithdrawHidden calldata w, PqzPoolOutput calldata out, bytes calldata proof, IPqzToken.PqzSignedVerdict calldata pqzVerdict) internal {
        PqzPoolWithdrawLib.f5();
    }

    function _mtxPoolWithdrawStepABody(PqzPoolWithdrawStepA calldata w, bytes calldata proof, IPqzToken.PqzSignedVerdict calldata pqzVerdict) internal {
        PqzPoolWithdrawLib.f6();
    }

    function _mtxPoolWithdrawStepBBody(PqzPoolWithdrawStepB calldata b, PqzPoolOutput calldata out, bytes calldata proof, IPqzToken.PqzSignedVerdict calldata pqzVerdict) internal {
        PqzPoolWithdrawLib.f7();
    }

    function _mtxPoolLinkBody(PqzPoolLinkOpen calldata l, PqzPoolLink calldata link, bytes calldata proof, IPqzToken.PqzSignedVerdict calldata pqzVerdict) internal {
        PqzPoolWithdrawLib.f8();
    }

    function _mtxPoolRagequitBody(PqzPoolRagequit calldata r, PqzPoolOutput calldata out, bytes calldata proof, IUARegistry.UASig calldata poolAuth, IPqzToken.PqzSignedVerdict calldata pqzVerdict) internal {
        PqzPoolExitLib.f9();
    }

    function _poolExcludeBody(uint64 depositNo, bytes32 ref, PqzPoolDigest[] calldata path, bytes32 chainUid_) internal {
        PqzPoolExitLib.f10();
    }

    function _mtxPoolPostAspRootBody(PqzPoolAspRoot calldata a, IUARegistry.UASig calldata auth) internal {
        PqzPoolExitLib.f11();
    }

    function _poolOnBody() internal view returns (bool) {
        return PqzPoolViewLib.f12() != 0;
    }

    function _poolConfigBody() internal view returns (IFactoryToken.PqzPoolConfig memory) {
        return _zIFactoryToken_PqzPoolConfig(PqzPoolViewLib.f13());
    }

    function _poolConstantBody() internal view returns (uint256[6] memory) {
        return _c6(PqzPoolViewLib.f14());
    }

    function _poolSinkBody() internal view returns (bytes32, address, bytes32) {
        return (bytes32(PqzPoolViewLib.f15()), address(uint160(PqzPoolViewLib.f15())), bytes32(PqzPoolViewLib.f15()));
    }

    function _poolPsidBody() internal view returns (bytes32) {
        return bytes32(PqzPoolViewLib.f16());
    }

    function _poolWithdrawFormBody() internal view returns (uint8) {
        return uint8(PqzPoolViewLib.f17());
    }

    function _poolAssocStepBody() internal view returns (uint8) {
        return uint8(PqzPoolViewLib.f18());
    }

    function _poolRootsBody() internal view returns (PqzPoolDigest[] memory) {
        return new PqzPoolDigest[](PqzPoolViewLib.f19() & 1);
    }

    function _poolLeavesBody(uint32 from, uint32 count) internal view returns (PqzPoolDigest[] memory) {
        return new PqzPoolDigest[](PqzPoolViewLib.f20() & 1);
    }

    function _poolNextIndexBody() internal view returns (uint32) {
        return uint32(PqzPoolViewLib.f21());
    }

    function _poolReservedLeavesBody() internal view returns (uint32) {
        return uint32(PqzPoolViewLib.f22());
    }

    function _poolNullifierBody(PqzPoolDigest calldata nf) internal view returns (PqzPoolNullifierRecord memory) {
        return _zPqzPoolNullifierRecord(PqzPoolViewLib.f23());
    }

    function _poolStepABody(PqzPoolDigest calldata nf) internal view returns (PqzPoolStepARecord memory) {
        return _zPqzPoolStepARecord(PqzPoolViewLib.f24());
    }

    function _poolLinkBody(PqzPoolDigest calldata nf) internal view returns (PqzPoolLinkRecord memory) {
        return _zPqzPoolLinkRecord(PqzPoolViewLib.f25());
    }

    function _poolDepositBody(uint64 n) internal view returns (PqzPoolDepositRecord memory) {
        return _zPqzPoolDepositRecord(PqzPoolViewLib.f26());
    }

    function _poolDepositCountBody() internal view returns (uint64) {
        return uint64(PqzPoolViewLib.f27());
    }

    function _poolDepositCountBody(bytes32 ua) internal view returns (uint64) {
        return uint64(PqzPoolViewLib.f28());
    }

    function _poolDepositAtBody(bytes32 ua, uint256 i) internal view returns (uint64) {
        return uint64(PqzPoolViewLib.f29());
    }

    function _poolDeliveriesBody(uint64 from, uint256 count) internal view returns (PqzPoolDeliveryRecord[] memory) {
        return new PqzPoolDeliveryRecord[](PqzPoolViewLib.f30() & 1);
    }

    function _poolAssocRootsBody() internal view returns (PqzPoolDigest[] memory, uint64) {
        return (new PqzPoolDigest[](PqzPoolViewLib.f31() & 1), uint64(PqzPoolViewLib.f31()));
    }

    function _poolAspRootsBody() internal view returns (PqzPoolDigest[] memory, uint64) {
        return (new PqzPoolDigest[](PqzPoolViewLib.f32() & 1), uint64(PqzPoolViewLib.f32()));
    }

    function _poolDepositsBody(uint64 from, uint256 count) internal view returns (PqzPoolDepositRecord[] memory) {
        return new PqzPoolDepositRecord[](PqzPoolViewLib.f33() & 1);
    }

    function _poolCompletionsBody(uint64 from, uint256 count) internal view returns (uint64[] memory, uint64) {
        return (new uint64[](PqzPoolViewLib.f34() & 1), uint64(PqzPoolViewLib.f34()));
    }

    function _poolSpendsBody(uint64 from, uint256 count) internal view returns (PqzPoolSpend[] memory, uint64) {
        return (new PqzPoolSpend[](PqzPoolViewLib.f35() & 1), uint64(PqzPoolViewLib.f35()));
    }

    function _poolDepositHiddenStatementBody(IPqzToken.PqzTransferArgs calldata t, PqzPoolDigest calldata commitment, PqzPoolDelivery calldata delivery, bytes32 binding) internal view returns (bytes memory) {
        return abi.encodePacked(PqzPoolStmtLib.f36());
    }

    function _poolNoteInStatementBody(PqzPoolNoteIn calldata n) internal view returns (bytes memory) {
        return abi.encodePacked(PqzPoolStmtLib.f37());
    }

    function _poolWithdrawStatementBody(PqzPoolWithdraw calldata w) internal view returns (bytes memory) {
        return abi.encodePacked(PqzPoolStmtLib.f38());
    }

    function _poolWithdrawHiddenStatementBody(PqzPoolWithdrawHidden calldata w, PqzPoolOutput calldata out) internal view returns (bytes memory) {
        return abi.encodePacked(PqzPoolStmtLib.f39());
    }

    function _poolStepAStatementBody(PqzPoolWithdrawStepA calldata w) internal view returns (bytes memory) {
        return abi.encodePacked(PqzPoolStmtLib.f40());
    }

    function _poolStepBStatementBody(PqzPoolWithdrawStepB calldata b, PqzPoolOutput calldata out) internal view returns (bytes memory) {
        return abi.encodePacked(PqzPoolStmtLib.f41());
    }

    function _poolLinkStatementBody(PqzPoolLinkOpen calldata l, PqzPoolLink calldata link) internal view returns (bytes memory) {
        return abi.encodePacked(PqzPoolStmtLib.f42());
    }

    function _poolRagequitStatementBody(PqzPoolRagequit calldata r, PqzPoolOutput calldata out) internal view returns (bytes memory) {
        return abi.encodePacked(PqzPoolStmtLib.f43());
    }

    function _zIFactoryToken_PqzPoolConfig(uint256 v) private pure returns (IFactoryToken.PqzPoolConfig memory x) {
        x.mode = uint8(v);
    }

    function _zPqzPoolDepositRecord(uint256 v) private pure returns (PqzPoolDepositRecord memory x) {
        x.status = uint8(v);
    }

    function _zPqzPoolLinkRecord(uint256 v) private pure returns (PqzPoolLinkRecord memory x) {
        x.feeL = uint64(v);
    }

    function _zPqzPoolNullifierRecord(uint256 v) private pure returns (PqzPoolNullifierRecord memory x) {
        x.kind = uint8(v);
    }

    function _zPqzPoolStepARecord(uint256 v) private pure returns (PqzPoolStepARecord memory x) {
        x.feeB = uint64(v);
    }

    function _c6(uint256 v) private pure returns (uint256[6] memory c) {
        c[0] = v;
    }
}
