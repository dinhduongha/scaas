// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IFactoryToken} from "../../factory/IFactoryToken.sol";
import {IPqzToken} from "../IPqzToken.sol";
import {IUARegistry} from "../../ua/IUARegistry.sol";
import {MetaTxLib} from "../../common/MetaTxLib.sol";
import "./PqzPoolTypes.sol";

/// SIZE SKETCH ONLY: the pool's declared entries and views (§6, PQP-0042, PQP-0061). UNAUDITED.
interface IPqzPool {
    function mtxPoolDepositHidden(IPqzToken.PqzTransferArgs calldata t, PqzPoolDigest calldata commitment, PqzPoolDelivery calldata delivery, bytes calldata proof, IUARegistry.UASig calldata pqzAuth, bytes calldata accHint, IPqzToken.PqzSignedVerdict calldata pqzVerdict) external;
    function mtxPoolDepositHidden(MetaTxLib.UAEnvelope calldata e, IPqzToken.PqzTransferArgs calldata t, PqzPoolDigest calldata commitment, PqzPoolDelivery calldata delivery, bytes calldata proof, IUARegistry.UASig calldata pqzAuth, bytes calldata accHint, IUARegistry.UASig calldata auth, IPqzToken.PqzSignedVerdict calldata pqzVerdict) external;
    function mtxPoolDepositComplete(PqzPoolNoteIn calldata n, bytes calldata proof, IPqzToken.PqzSignedVerdict calldata pqzVerdict) external;
    function mtxPoolDepositPublic(PqzPoolPublicDeposit calldata d, IUARegistry.UASig calldata poolAuth) external;
    function mtxPoolWithdraw(PqzPoolWithdraw calldata w, bytes calldata proof, IPqzToken.PqzSignedVerdict calldata pqzVerdict) external;
    function mtxPoolWithdrawHidden(PqzPoolWithdrawHidden calldata w, PqzPoolOutput calldata out, bytes calldata proof, IPqzToken.PqzSignedVerdict calldata pqzVerdict) external;
    function mtxPoolWithdrawStepA(PqzPoolWithdrawStepA calldata w, bytes calldata proof, IPqzToken.PqzSignedVerdict calldata pqzVerdict) external;
    function mtxPoolWithdrawStepB(PqzPoolWithdrawStepB calldata b, PqzPoolOutput calldata out, bytes calldata proof, IPqzToken.PqzSignedVerdict calldata pqzVerdict) external;
    function mtxPoolLink(PqzPoolLinkOpen calldata l, PqzPoolLink calldata link, bytes calldata proof, IPqzToken.PqzSignedVerdict calldata pqzVerdict) external;
    function mtxPoolRagequit(PqzPoolRagequit calldata r, PqzPoolOutput calldata out, bytes calldata proof, IUARegistry.UASig calldata poolAuth, IPqzToken.PqzSignedVerdict calldata pqzVerdict) external;
    function poolExclude(uint64 depositNo, bytes32 ref, PqzPoolDigest[] calldata path, bytes32 chainUid_) external;
    function mtxPoolPostAspRoot(PqzPoolAspRoot calldata a, IUARegistry.UASig calldata auth) external;
    function poolOn() external view returns (bool);
    function poolConfig() external view returns (IFactoryToken.PqzPoolConfig memory);
    function poolConstant() external view returns (uint256[6] memory);
    function poolSink() external view returns (bytes32, address, bytes32);
    function poolPsid() external view returns (bytes32);
    function poolWithdrawForm() external view returns (uint8);
    function poolAssocStep() external view returns (uint8);
    function poolRoots() external view returns (PqzPoolDigest[] memory);
    function poolLeaves(uint32 from, uint32 count) external view returns (PqzPoolDigest[] memory);
    function poolNextIndex() external view returns (uint32);
    function poolReservedLeaves() external view returns (uint32);
    function poolNullifier(PqzPoolDigest calldata nf) external view returns (PqzPoolNullifierRecord memory);
    function poolStepA(PqzPoolDigest calldata nf) external view returns (PqzPoolStepARecord memory);
    function poolLink(PqzPoolDigest calldata nf) external view returns (PqzPoolLinkRecord memory);
    function poolDeposit(uint64 n) external view returns (PqzPoolDepositRecord memory);
    function poolDepositCount() external view returns (uint64);
    function poolDepositCount(bytes32 ua) external view returns (uint64);
    function poolDepositAt(bytes32 ua, uint256 i) external view returns (uint64);
    function poolDeliveries(uint64 from, uint256 count) external view returns (PqzPoolDeliveryRecord[] memory);
    function poolAssocRoots() external view returns (PqzPoolDigest[] memory, uint64);
    function poolAspRoots() external view returns (PqzPoolDigest[] memory, uint64);
    function poolDeposits(uint64 from, uint256 count) external view returns (PqzPoolDepositRecord[] memory);
    function poolCompletions(uint64 from, uint256 count) external view returns (uint64[] memory, uint64);
    function poolSpends(uint64 from, uint256 count) external view returns (PqzPoolSpend[] memory, uint64);
    function poolDepositHiddenStatement(IPqzToken.PqzTransferArgs calldata t, PqzPoolDigest calldata commitment, PqzPoolDelivery calldata delivery, bytes32 binding) external view returns (bytes memory);
    function poolNoteInStatement(PqzPoolNoteIn calldata n) external view returns (bytes memory);
    function poolWithdrawStatement(PqzPoolWithdraw calldata w) external view returns (bytes memory);
    function poolWithdrawHiddenStatement(PqzPoolWithdrawHidden calldata w, PqzPoolOutput calldata out) external view returns (bytes memory);
    function poolStepAStatement(PqzPoolWithdrawStepA calldata w) external view returns (bytes memory);
    function poolStepBStatement(PqzPoolWithdrawStepB calldata b, PqzPoolOutput calldata out) external view returns (bytes memory);
    function poolLinkStatement(PqzPoolLinkOpen calldata l, PqzPoolLink calldata link) external view returns (bytes memory);
    function poolRagequitStatement(PqzPoolRagequit calldata r, PqzPoolOutput calldata out) external view returns (bytes memory);
}
