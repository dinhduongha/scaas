// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IZetherToken} from "../IZetherToken.sol";
import {UAKinds} from "../../ua/UAKinds.sol";

/// @title The Zether pool's constants and the Σ structs (anonymity contract spec ZAP-0005, ZAP-0006, ZAP-0024, §5). UNAUDITED.
library ZetherPoolTypes {
    /// The BLS12-381 group order: every pool word is a field element below it (`NotAField`).
    uint256 internal constant R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001; // `PoseidonBls.R`, not imported: a face reads this file
    /// §5: the pool signatures' purpose in `registry.requireAuthorized`.
    bytes32 internal constant PURPOSE_ZETHER_POOL = UAKinds.PURPOSE_ZETHER_POOL;
    /// ZAP-0005: `H_pool`'s DST, suite `BLS12381G1_XMD:SHA-256_SSWU_RO_`.
    bytes internal constant SINK_DST = "SCAAS-ZETHER-POOL-SINK-V1_BLS12381G1_XMD:SHA-256_SSWU_RO_";
    bytes32 internal constant POOL_ID_TAG = keccak256("SCAAS-ZETHER-POOL-ID-V1"); // ZAP-0006
    bytes32 internal constant LABEL_TAG = keccak256("SCAAS-ZETHER-POOL-LABEL-V1"); // ZAP-0024
    /// ZAP-0010: a deposit's source.
    uint8 internal constant SOURCE_HIDDEN = 1;
    uint8 internal constant SOURCE_PUBLIC = 2;
    /// §5.3: a withdraw's leg.
    uint8 internal constant LEG_PUBLIC = 1;
    uint8 internal constant LEG_ZETHER = 2;
    /// ZAP-0008: a spend's kind in its nullifier record.
    uint8 internal constant SPEND_WITHDRAW = 1;
    uint8 internal constant SPEND_RAGEQUIT = 2;
    uint8 internal constant SPEND_WITHDRAW_HIDDEN = 3;
    uint8 internal constant SPEND_PAY_WITH_TAX = 4; // ZPX-0012: a taxed hidden withdraw
    uint8 internal constant SPEND_WITHDRAW_HIDDEN_SECOND_AUDITOR = 5; // SAU-0033: 3 with a second auditor
    uint8 internal constant SPEND_PAY_WITH_TAX_SECOND_AUDITOR = 6; // SAU-0039: 4 with a second auditor

    /// ZAP-0055: a payment delivery. Populated: `kemScheme` 1 (ML-KEM-1024), `kemCt` 1,600 B, `sealedNote` 93 B,
    /// `creatorMemo` 49 B under `CREATOR` and empty under `LINEAGE`; the one empty form is `kemScheme` 0 with every field
    /// empty. `sealedNote`, not `sealed` (a Solidity reserved word; ARCH-POS-0031's Change of 2026-12-06).
    struct ZetherPoolDelivery {
        uint8 kemScheme;
        bytes kemCt;
        bytes sealedNote;
        bytes creatorMemo;
    }

    /// ZAP-0011, ZAP-0066: a delivery record as `poolDeliveries` returns it: the leaf it delivers and the delivery.
    struct ZetherPoolDeliveryRecord {
        uint32 leafIndex;
        ZetherPoolDelivery delivery;
    }

    /// ZAP-0010, ZAP-0066 (review B-10): a deposit record by named fields, as `poolDeposit` returns it; `ref` read as
    /// `entryRef` on a hidden deposit (source 1), as `denomination` and `salt` on a public one (source 2); `sendCounter`
    /// the hidden deposit's own (0 is a counter too: `source` alone tells the two apart), 0 on a public one.
    struct ZetherPoolDepositRecord {
        bytes32 depositor;
        bytes32 entryRef;
        uint64 denomination;
        bytes16 salt;
        uint32 leafIndex;
        uint32 depositIndex;
        uint8 source;
        bool excluded;
        uint64 sendCounter;
        bytes32 excludeRef; // the reference of its exclusion (PFS-0023), 0 for none
    }

    /// ZAP-0008, ZAP-0066 (review B-10): a nullifier's record by named fields, as `poolNullifier` returns it: `kind` 0
    /// (unspent), 1 withdraw, 2 ragequit, 3 hidden-amount withdraw; `withdrawMemo` the kind-3 spend's `wMemo`; `depositIndex` the kind-2 spend's deposit, its label's
    /// place in the list of deposits (PFS-0007; 0 on every other kind).
    struct ZetherPoolNullifierRecord {
        uint8 kind;
        uint32 changeIndex;
        uint64 amount;
        uint64 fee;
        bytes32 withdrawMemo;
        uint32 depositIndex;
    }

    /// ZAP-0066, ZAP-0056: one position of `poolSpends`: the nullifier, its record (`withdrawMemo` included), and, all
    /// zero where none, the hidden withdraw's credit record and the auditor link record.
    struct ZetherPoolSpendRecord {
        bytes32 nullifier;
        ZetherPoolNullifierRecord record;
        ZetherPoolCreditRecord credit;
        ZetherPoolAuditorLinkRecord link;
    }

    /// ZAP-0067: the opening PoK of a commit-and-prove commitment, 224 B.
    struct ZetherPoolOpeningPok {
        IZetherToken.G1 a;
        uint256 zV;
        uint256 zR0;
        uint256 zR1;
    }

    /// §5.3, ZAP-0019: a withdraw's own fields (unsigned: the proof of the spend secret is the authority). `leg` 1
    /// `PUBLIC`, 2 `ZETHER`; `relayer` the fee's payee id only.
    struct ZetherPoolWithdraw {
        bytes32 chainUid;
        bytes32 root;
        bytes32 aspRoot;
        bytes32 nullifier;
        bytes32 changeLeaf;
        uint8 leg;
        bytes32 recipient;
        uint64 amount;
        bytes32 relayer;
        uint64 fee;
        uint64 validUntilBlock;
    }

    /// §5.7, ZAP-0061: the hidden-amount withdraw's own fields; `recipient` a registered Zether UA, `wMemo` ZAP-0064's.
    struct ZetherPoolWithdrawHidden {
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
    }

    /// ZAP-0039: the deposit's Σ link with the PoK of its `cCp`.
    struct ZetherPoolSigma {
        IZetherToken.G1 cCp;
        IZetherToken.G1 a1;
        IZetherToken.G1 a2;
        uint256 zV;
        uint256 zS;
        uint256 zR0;
        uint256 zR1;
        ZetherPoolOpeningPok pok;
    }

    /// ZAP-0040: the auditor link with the PoK of its `cCp`.
    struct ZetherPoolAuditorLink {
        IZetherToken.G1 cA;
        IZetherToken.G1 dA;
        IZetherToken.G1 cCp;
        IZetherToken.G1 a1;
        IZetherToken.G1 a2;
        IZetherToken.G1 a3;
        uint256 zL;
        uint256 zT;
        uint256 zR0;
        uint256 zR1;
        ZetherPoolOpeningPok pok;
    }

    /// ZAP-0013, ZAP-0066: an auditor link record as `poolAuditorLink` returns it: the link's statement points and the
    /// epoch of the auditor key it was made under (CTR-ZTH-0095).
    struct ZetherPoolAuditorLinkRecord {
        IZetherToken.G1 cA;
        IZetherToken.G1 dA;
        IZetherToken.G1 cCp;
        uint32 keyEpoch;
    }

    /// ZAP-0065: the hidden withdraw's credit (`cWa = dWa = O` without the auditor copy).
    struct ZetherPoolCredit {
        IZetherToken.G1 cW;
        IZetherToken.G1 dW;
        IZetherToken.G1 cWa;
        IZetherToken.G1 dWa;
        IZetherToken.G1 cCpW;
    }

    /// ZAP-0065: the credit's Σ link with the PoK of `cCpW` (`a3 = a4 = O`, `zT = 0` without the copy).
    struct ZetherPoolCreditSigma {
        IZetherToken.G1 a1;
        IZetherToken.G1 a2;
        IZetherToken.G1 a3;
        IZetherToken.G1 a4;
        IZetherToken.G1 a5;
        uint256 zW;
        uint256 zS;
        uint256 zT;
        uint256 zR0;
        uint256 zR1;
        ZetherPoolOpeningPok pok;
    }

    /// ZAP-0013, ZAP-0066: a hidden withdraw's credit record as `poolCredit` returns it: `R_w = Y_rcpt ‖ C_w ‖ D_w ‖ C_wa ‖
    /// D_wa` read from state, the epoch of the auditor key the credit was made under and that epoch's key (empty under
    /// `NONE`).
    struct ZetherPoolCreditRecord {
        IZetherToken.G1 yRcpt;
        IZetherToken.G1 cW;
        IZetherToken.G1 dW;
        IZetherToken.G1 cWa;
        IZetherToken.G1 dWa;
        uint32 keyEpoch;
        bytes auditorKey;
    }

    /// ZPX-0004, ZPX-0010: one leg of a taxed withdraw's credit: `c = v·G + s·Y`, the auditor copy (`O` when left out), the
    /// Pedersen commitment `v` the range proofs stand on.
    struct ZetherPoolTaxCreditLeg {
        IZetherToken.G1 c;
        IZetherToken.G1 cA;
        IZetherToken.G1 dA;
        IZetherToken.G1 v;
    }

    /// ZPX-0010: a taxed withdraw's credit: one `dW` for the legs, `cCpW` the proof's commitment to their sum; `relayFee`
    /// all `O` without a fee leg.
    struct ZetherPoolTaxCredit {
        IZetherToken.G1 dW;
        IZetherToken.G1 cCpW;
        ZetherPoolTaxCreditLeg net;
        ZetherPoolTaxCreditLeg tax;
        ZetherPoolTaxCreditLeg relayFee;
    }

    /// ZPX-0004: a leg's part of the link.
    struct ZetherPoolTaxSigmaLeg {
        IZetherToken.G1 a2;
        IZetherToken.G1 a3;
        IZetherToken.G1 a4;
        IZetherToken.G1 a6;
        uint256 zV;
        uint256 zT;
        uint256 zG;
    }

    /// ZPX-0004, ZPX-0010: the taxed credit's Σ link with the PoK of `cCpW`. The member order is not the transcript's.
    struct ZetherPoolTaxSigma {
        IZetherToken.G1 a1;
        IZetherToken.G1 a5;
        ZetherPoolTaxSigmaLeg net;
        ZetherPoolTaxSigmaLeg tax;
        ZetherPoolTaxSigmaLeg relayFee;
        uint256 zS;
        uint256 zR0;
        uint256 zR1;
        ZetherPoolOpeningPok pok;
    }

    /// ZPX-0010: the taxed withdraw's own fields, its member order the typed struct's: the hidden withdraw's words without
    /// its recipient; the parties (`feePayee` 0 without a fee leg); the terms the payer proved against, equal to the words
    /// in force; `payId`; each envelope's KEM version (0 without one); the class the payer names.
    struct ZetherPoolPayWithTax {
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
    }

    /// ZPX-0012: a taxed spend's tax record: `taxClass` 1 to 16 (0: not a taxed spend), which parts it has, the parties, the
    /// payer's `splitMemo`, and where the envelopes are.
    struct ZetherPoolTaxRecord {
        uint8 taxClass;
        bool feeLeg;
        bool auditorOn;
        bool envelopePayee;
        bool envelopeTax;
        bytes32 payee;
        bytes32 taxAccount;
        bytes32 feePayee;
        bytes32 payId;
        bytes24 splitMemo;
        address envelopeData;
        uint16 termsVersion;
        uint16 minAmtVersion;
        uint16 feeFloorsVersion;
    }

    /// ZPX-0012: one position of `poolTaxedSpends`, and `poolTaxed`'s answer; empty for a spend of another kind.
    /// `creditRecord` is `Y ‖ c ‖ dW ‖ cA ‖ dA` (640 B) per leg in leg order, with the epoch of the auditor key it was made
    /// under and that epoch's key (empty under `NONE`); `envelopes` is `envelope ‖ be8(kemVersion)` per present envelope in
    /// role order, told apart by the record's two flags.
    struct ZetherPoolTaxedSpend {
        bytes creditRecord;
        uint32 keyEpoch;
        bytes auditorKey;
        ZetherPoolTaxRecord tax;
        bytes envelopes;
    }
}
