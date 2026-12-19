// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IZetherToken} from "../../../../src/zether/IZetherToken.sol";
import {ZetherPoolLib} from "../../../../src/zether/pool/ZetherPoolLib.sol";
import {ZetherPoolTypes as T} from "../../../../src/zether/pool/ZetherPoolTypes.sol";

/// The pool's Σ links and opening PoKs, each with its transcript state before `e`, for the Σ tests (L2 plan Task 10).
/// UNAUDITED.
contract PoolSigmaHarness {
    function depositState(
        ZetherPoolLib.Dom memory d,
        bytes32 stmt,
        ZetherPoolLib.DepositLinkStmt memory p,
        ZetherPoolLib.Bases memory b,
        T.ZetherPoolSigma memory s
    ) external pure returns (bytes32) {
        return ZetherPoolLib._depositState(d, stmt, p, b, s);
    }

    function verifyDeposit(
        ZetherPoolLib.Dom memory d,
        bytes32 stmt,
        ZetherPoolLib.DepositLinkStmt memory p,
        ZetherPoolLib.Bases memory b,
        T.ZetherPoolSigma memory s
    ) external view {
        ZetherPoolLib._verifyDepositSigma(d, stmt, p, b, s);
    }

    function auditState(
        ZetherPoolLib.Dom memory d,
        bytes32 stmt,
        IZetherToken.G1 memory yA,
        uint64 keyEpoch,
        ZetherPoolLib.Bases memory b,
        T.ZetherPoolAuditorLink memory l
    ) external pure returns (bytes32) {
        return ZetherPoolLib._auditState(d, stmt, yA, keyEpoch, b, l);
    }

    function verifyAudit(
        ZetherPoolLib.Dom memory d,
        bytes32 stmt,
        IZetherToken.G1 memory yA,
        uint64 keyEpoch,
        ZetherPoolLib.Bases memory b,
        T.ZetherPoolAuditorLink memory l
    ) external view {
        ZetherPoolLib._verifyAuditorLink(d, stmt, yA, keyEpoch, b, l);
    }

    function creditState(
        ZetherPoolLib.Dom memory d,
        bytes32 stmt,
        ZetherPoolLib.CreditLinkStmt memory w,
        ZetherPoolLib.Bases memory b,
        T.ZetherPoolCredit memory c,
        T.ZetherPoolCreditSigma memory s
    ) external pure returns (bytes32) {
        return ZetherPoolLib._creditState(d, stmt, w, b, c, s);
    }

    function verifyCredit(
        ZetherPoolLib.Dom memory d,
        bytes32 stmt,
        ZetherPoolLib.CreditLinkStmt memory w,
        ZetherPoolLib.Bases memory b,
        T.ZetherPoolCredit memory c,
        T.ZetherPoolCreditSigma memory s
    ) external view {
        ZetherPoolLib._verifyCreditSigma(d, stmt, w, b, c, s);
    }

    function pokState(
        ZetherPoolLib.Dom memory d,
        bytes32 stmt,
        uint8 role,
        bytes32 proofHash,
        ZetherPoolLib.Bases memory b,
        IZetherToken.G1 memory cCp,
        T.ZetherPoolOpeningPok memory pok
    ) external pure returns (bytes32) {
        return ZetherPoolLib._pokState(d, stmt, role, proofHash, b, cCp, pok);
    }

    function verifyPok(
        ZetherPoolLib.Dom memory d,
        bytes32 stmt,
        uint8 role,
        bytes32 proofHash,
        ZetherPoolLib.Bases memory b,
        IZetherToken.G1 memory cCp,
        T.ZetherPoolOpeningPok memory pok
    ) external view {
        ZetherPoolLib._verifyOpeningPok(d, stmt, role, proofHash, b, cCp, pok);
    }

    /// The challenge every Σ and PoK check takes (`e ≠ 0`, else the caller's error), set by the test.
    function nonZero(uint256 e, bytes4 err) external pure returns (uint256) {
        return ZetherPoolLib._nonZero(e, err);
    }
}
