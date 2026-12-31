// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {SSTORE2} from "../../common/SSTORE2.sol";
import {ChainEnvCode} from "../../factory/ChainEnvCode.sol";
import {IFactoryToken} from "../../factory/IFactoryToken.sol";
import {IOpenFactory} from "../../factory/IOpenFactory.sol";
import {PqzPoolStore} from "./PqzPoolStore.sol";
import {
    POOL_SINK,
    PqzPoolDelivery,
    PqzPoolDeliveryRecord,
    PqzPoolDepositRecord,
    PqzPoolDigest,
    PqzPoolLinkRecord,
    PqzPoolNullifierRecord,
    PqzPoolSpendRecord,
    PqzPoolStepARecord,
    PqzPoolTyped
} from "./PqzPoolTypes.sol";

/// @title The pool's views (PQP-0042): the records of PQP-0009 by their keys and the ordered pages a wallet or the auditor
///        reads. A linked external library (PQP-0004), reached by `DELEGATECALL` from module O, so the state read is the
///        token's `scaas.pqz.pool` namespace. A page takes `count ≤ 100`, else `IOpenFactory.PageTooLarge(count)` (never
///        clamped); a `from` at or past the end answers an empty page, a page crossing the end the records that exist.
///        **UNAUDITED.**
library PqzPoolViewLib {
    uint256 internal constant MAX_PAGE = 100; // OpenFactory.MAX_PAGE
    uint256 internal constant KEM_CT = 1600; // PQP-0081's lengths
    uint256 internal constant SEALED = 133;
    uint256 internal constant MEMO = 81;

    /// the length of the page `from` .. `from + count` of a log of `total`
    function _page(uint64 from, uint64 count, uint256 total) private pure returns (uint256) {
        if (count > MAX_PAGE) revert IOpenFactory.PageTooLarge(count);
        return from >= total ? 0 : total - from < count ? total - from : count;
    }

    /// the record key of `nf`, canonical (a lane `≥ q` is no nullifier: `PoolNotCanonical`, never an empty record)
    function _key(PqzPoolDigest calldata nf) private pure returns (bytes32) {
        PqzPoolTyped.canonical(nf);
        return keccak256(abi.encode(nf));
    }

    function poolOn() public view returns (bool) {
        return PqzPoolStore.layout().on;
    }

    function poolConfig() public view returns (IFactoryToken.PqzPoolConfig memory) {
        return PqzPoolStore.layout().config;
    }

    function poolConstant() public view returns (uint256[6] memory pi) {
        uint64[6] storage s = PqzPoolStore.layout().pi;
        for (uint256 i; i < 6; ++i) {
            pi[i] = s[i];
        }
    }

    function poolSink() public view returns (bytes32, address, bytes32) {
        return (POOL_SINK, PqzPoolStore.layout().sinkPointer, PqzPoolStore.sinkSeed(ChainEnvCode.chainUid()));
    }

    function poolPsid() public view returns (bytes32) {
        return PqzPoolStore.layout().psid;
    }

    function poolWithdrawForm() public view returns (uint8) {
        return PqzPoolStore.layout().withdrawForm;
    }

    function poolAssocStep() public view returns (uint8) {
        return PqzPoolStore.layout().assocStep;
    }

    function poolRoots() public view returns (PqzPoolDigest[30] memory roots, uint64 rootCount) {
        PqzPoolStore.Tree storage n = PqzPoolStore.layout().notes;
        return (n.roots, n.rootCount);
    }

    function poolLeaves(uint64 from, uint64 count) public view returns (PqzPoolDigest[] memory r) {
        PqzPoolStore.Tree storage n = PqzPoolStore.layout().notes;
        r = new PqzPoolDigest[](_page(from, count, n.nextIndex));
        for (uint256 i; i < r.length; ++i) {
            r[i] = n.leaves[from + i];
        }
    }

    function poolNextIndex() public view returns (uint64) {
        return PqzPoolStore.layout().notes.nextIndex;
    }

    function poolReservedLeaves() public view returns (uint64) {
        return PqzPoolStore.layout().notes.reservedLeaves;
    }

    function poolNullifier(PqzPoolDigest calldata nf) public view returns (PqzPoolNullifierRecord memory r) {
        r = _nullifier(_key(nf));
    }

    function poolStepA(PqzPoolDigest calldata nf) public view returns (PqzPoolStepARecord memory) {
        return _stepA(_key(nf));
    }

    function poolLink(PqzPoolDigest calldata nf) public view returns (PqzPoolLinkRecord memory) {
        return _link(_key(nf));
    }

    function poolDeposit(uint64 n) public view returns (PqzPoolDepositRecord memory r) {
        PqzPoolStore.Deposit storage d = PqzPoolStore.layout().deposits[n];
        (r.depositor, r.entryRef, r.commitment, r.salt, r.sendCounter, r.keyVersion) =
        (d.depositor, d.entryRef, d.commitment, d.salt, d.sendCounter, d.keyVersion);
        (r.denomination, r.leafIndex, r.source, r.status, r.excluded, r.excludeRef) =
        (d.denomination, d.leafIndex, d.source, d.status, d.excluded, d.excludeRef);
        r.proofHash = d.proofHash;
    }

    function poolDepositCount() public view returns (uint64) {
        return PqzPoolStore.layout().depositCount;
    }

    function poolDepositCountOf(bytes32 ua) public view returns (uint64) {
        return uint64(PqzPoolStore.layout().depositsOf[ua].length);
    }

    /// `ua`'s `i`-th deposit number (an index past the end is the array's panic)
    function poolDepositAt(bytes32 ua, uint64 i) public view returns (uint64) {
        return PqzPoolStore.layout().depositsOf[ua][i];
    }

    /// the delivery records `from` .. `from + count`, each with its bytes decoded from its SSTORE2 data
    /// (`kemScheme ‖ kemCt ‖ sealedNote ‖ creatorMemo`)
    function poolDeliveries(uint64 from, uint64 count) public view returns (PqzPoolDeliveryRecord[] memory r) {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        r = new PqzPoolDeliveryRecord[](_page(from, count, l.deliveryCount));
        for (uint256 i; i < r.length; ++i) {
            PqzPoolStore.Delivery storage s = l.deliveries[from + i];
            (r[i].leafIndex, r[i].depositNo) = (s.leafIndex, s.depositNo);
            PqzPoolDelivery memory d = r[i].delivery;
            d.kemScheme = uint8(SSTORE2.read(s.pointer, 0, 1)[0]);
            d.kemCt = SSTORE2.read(s.pointer, 1, KEM_CT);
            d.sealedNote = SSTORE2.read(s.pointer, 1 + KEM_CT, SEALED);
            d.creatorMemo = SSTORE2.read(s.pointer, 1 + KEM_CT + SEALED, MEMO);
        }
    }

    function poolDeliveryCount() public view returns (uint64) {
        return PqzPoolStore.layout().deliveryCount;
    }

    function poolAssocRoots()
        public
        view
        returns (PqzPoolDigest[30] memory roots, uint64 rootCount, uint64 assocEpoch)
    {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        return (l.assoc.roots, l.assoc.rootCount, l.assocEpoch);
    }

    function poolAspRoots() public view returns (PqzPoolDigest[30] memory roots, uint64 aspSeq) {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        return (l.aspRoots, l.aspSeq);
    }

    /// the deposit records at positions (`depositNo`) `from` .. `from + count`, `excluded` and `status` included
    function poolDeposits(uint64 from, uint64 count) public view returns (PqzPoolDepositRecord[] memory r) {
        r = new PqzPoolDepositRecord[](_page(from, count, PqzPoolStore.layout().depositCount));
        for (uint256 i; i < r.length; ++i) {
            r[i] = poolDeposit(uint64(from + i));
        }
    }

    /// the completion log at positions `from` .. `from + count` (the `depositNo` of each step 2, in landing order) and
    /// `completionCount`
    function poolCompletions(uint64 from, uint64 count)
        public
        view
        returns (uint64[] memory depositNos, uint64 completionCount)
    {
        uint32[] storage c = PqzPoolStore.layout().completedDeposit;
        completionCount = uint64(c.length);
        depositNos = new uint64[](_page(from, count, c.length));
        for (uint256 i; i < depositNos.length; ++i) {
            depositNos[i] = c[from + i];
        }
    }

    /// the spend log at positions `from` .. `from + count`: per position its full key, its event and the records under the
    /// key; and `spendCount`
    function poolSpends(uint64 from, uint64 count)
        public
        view
        returns (PqzPoolSpendRecord[] memory r, uint64 spendCount)
    {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        spendCount = uint64(l.spendKey.length);
        r = new PqzPoolSpendRecord[](_page(from, count, spendCount));
        for (uint256 i; i < r.length; ++i) {
            bytes32 k = l.spendKey[from + i];
            (r[i].key, r[i].spendEvent) = (k, l.spendEvent[from + i]);
            (r[i].nullifier, r[i].stepA, r[i].link) = (_nullifier(k), _stepA(k), _link(k));
        }
    }

    function _nullifier(bytes32 k) private view returns (PqzPoolNullifierRecord memory r) {
        PqzPoolStore.Spend storage s = PqzPoolStore.layout().spends[k];
        (r.outBlob, r.auditorEpoch, r.w, r.salt, r.fee, r.changeIndex, r.kind) =
        (s.outBlob, s.auditorEpoch, s.w, s.salt, s.fee, s.changeIndex, s.kind);
        (r.vMemo, r.recipient, r.feeRecipient, r.proofHash) = (s.vMemo, s.recipient, s.feeRecipient, s.proofHash);
    }

    function _stepA(bytes32 k) private view returns (PqzPoolStepARecord memory r) {
        PqzPoolStore.StepA storage s = PqzPoolStore.layout().stepA[k];
        (r.cw, r.recipient, r.wMemo, r.feeB, r.auditorEpoch, r.consumed) =
        (s.cw, s.recipient, s.wMemo, s.feeB, s.auditorEpoch, s.consumed);
        r.proofHash = s.proofHash;
    }

    function _link(bytes32 k) private view returns (PqzPoolLinkRecord memory r) {
        PqzPoolStore.Link storage s = PqzPoolStore.layout().links[k];
        (r.linkCommit, r.blob, r.feeL, r.auditorEpoch, r.linked, r.keyVersion) =
        (s.linkCommit, s.blob, s.feeL, s.auditorEpoch, s.linked, s.keyVersion);
        (r.proofHash, r.pqzVerifierEpoch) = (s.proofHash, s.pqzVerifierEpoch);
    }
}
