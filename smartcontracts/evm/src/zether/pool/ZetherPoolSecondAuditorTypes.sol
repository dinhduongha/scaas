// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IZetherToken} from "../IZetherToken.sol";
import {ZetherPoolTypes} from "./ZetherPoolTypes.sol";

/// @title The structs of the pool payouts with a second auditor C (spec 2026-12-27-second-auditor SAU-0013, SAU-0014,
///        SAU-0033): types of their own, no built struct gains a member.
library ZetherPoolSecondAuditorTypes {
    /// SAU-0033: `ZetherPoolWithdrawHidden`'s fields, then C's UA and the payment reference's commitment.
    struct ZetherPoolWithdrawHiddenSecondAuditor {
        bytes32 chainUid;
        bytes32 root;
        bytes32 aspRoot;
        bytes32 nullifier;
        bytes32 changeLeaf;
        bytes32 recipient;
        bytes32 wMemo;
        bytes32 relayer;
        uint64 fee;
        uint64 validUntilBlock;
        bytes32 secondAuditorUA;
        bytes32 payId;
    }

    /// SAU-0013: the credit of a hidden withdraw with C's copy `cWa2` (`cWa = O` without the state's copy, `dWa` never).
    struct ZetherPoolCreditSecondAuditor {
        IZetherToken.G1 cW;
        IZetherToken.G1 dW;
        IZetherToken.G1 cWa;
        IZetherToken.G1 dWa;
        IZetherToken.G1 cCpW;
        IZetherToken.G1 cWa2;
    }

    /// SAU-0013: its Σ link (`a4 = O` without the state's copy) with the PoK of `cCpW`.
    struct ZetherPoolCreditSigmaSecondAuditor {
        IZetherToken.G1 a1;
        IZetherToken.G1 a2;
        IZetherToken.G1 a3;
        IZetherToken.G1 a4;
        IZetherToken.G1 a5;
        IZetherToken.G1 a6;
        uint256 zW;
        uint256 zS;
        uint256 zT;
        uint256 zR0;
        uint256 zR1;
        ZetherPoolTypes.ZetherPoolOpeningPok pok;
    }

    /// What the credit's link is made for: the payee's key and UA, the state's auditor's key (`O` exactly when the credit
    /// carries no copy for it) with the epoch, C's key and UA.
    struct CreditStatementSecondAuditor {
        IZetherToken.G1 yRcpt;
        bytes32 recipient;
        IZetherToken.G1 yA;
        uint64 keyEpoch;
        IZetherToken.G1 yC;
        bytes32 secondAuditorUA;
    }

    /// SAU-0014, SAU-0033: `ZetherPoolPayWithTax`'s fields, then C's UA.
    struct ZetherPoolPayWithTaxSecondAuditor {
        bytes32 chainUid;
        bytes32 root;
        bytes32 aspRoot;
        bytes32 nullifier;
        bytes32 changeLeaf;
        bytes32 wMemo;
        bytes32 relayer;
        uint64 fee;
        uint64 validUntilBlock;
        bytes32 payee;
        bytes32 taxAccount;
        bytes32 feePayee;
        uint32 taxRateLo;
        uint64 taxFloor;
        uint32 taxRateHi;
        uint64 taxCap;
        uint64 minAmt;
        uint32 feeRateLo;
        uint64 feeFloor;
        bytes32 payId;
        uint64 kemVersionPayee;
        uint64 kemVersionTax;
        uint8 taxClass;
        bytes32 secondAuditorUA;
    }

    /// SAU-0014: the payee's leg of a taxed credit, with C's copy `cA2` where the transcript absorbs it.
    struct ZetherPoolTaxCreditLegSecondAuditor {
        IZetherToken.G1 c;
        IZetherToken.G1 cA;
        IZetherToken.G1 dA;
        IZetherToken.G1 cA2;
        IZetherToken.G1 v;
    }

    /// SAU-0014: a taxed withdraw's credit; the tax leg and the fee leg are the built ones, with no copy for C.
    struct ZetherPoolTaxCreditSecondAuditor {
        IZetherToken.G1 dW;
        IZetherToken.G1 cCpW;
        ZetherPoolTaxCreditLegSecondAuditor net;
        ZetherPoolTypes.ZetherPoolTaxCreditLeg tax;
        ZetherPoolTypes.ZetherPoolTaxCreditLeg relayFee;
    }

    /// SAU-0014: its Σ link with C's `a7`, and the PoK of `cCpW`. The member order is not the transcript's.
    struct ZetherPoolTaxSigmaSecondAuditor {
        IZetherToken.G1 a1;
        IZetherToken.G1 a5;
        IZetherToken.G1 a7;
        ZetherPoolTypes.ZetherPoolTaxSigmaLeg net;
        ZetherPoolTypes.ZetherPoolTaxSigmaLeg tax;
        ZetherPoolTypes.ZetherPoolTaxSigmaLeg relayFee;
        uint256 zS;
        uint256 zR0;
        uint256 zR1;
        ZetherPoolTypes.ZetherPoolOpeningPok pok;
    }
}
