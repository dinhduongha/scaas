// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IUARegistry} from "../ua/IUARegistry.sol";
import {IPqzTaxedPayment} from "./IPqzTaxedPayment.sol";
import {IPqzToken} from "./IPqzToken.sol";
import {PqzPoolPayWithTaxSecondAuditor, PqzPoolTaxSecondAuditorOutput} from "./pool/PqzPoolSecondAuditorTypes.sol";
import {
    PqzPoolDigest,
    PqzPoolOutput,
    PqzPoolStepARecord,
    PqzPoolWithdrawHidden,
    PqzPoolWithdrawStepA,
    PqzPoolWithdrawStepB
} from "./pool/PqzPoolTypes.sol";

/// @title A second auditor C on a PQZ payment (spec 2026-12-27-second-auditor.md; kinds 4, 5, 12 and 13): the payer names one UA per
///        payment, which reads that payment's amount beside the token's own auditor or without it.
/// @notice **UNAUDITED.** Every reader of an entry takes `secondAuditorOf` first: a stored form with C is no built one's, and
///         no reader tells the two apart by a length (SAU-0038).
interface IPqzSecondAuditor {
    /// @notice What a transfer with C adds to `IPqzToken.PqzMultiArgs` (SAU-0030). `auditorUA`, `auditorKeyVersion`,
    ///         `auditorCheck`: the token's auditor as the built entries name it. `vSecondAuditor`: C's copy of each leg, in leg
    ///         order. On an opening token (one payee) `uFrom` and the readers' openings, `openingAuditor` with the auditor's copy
    ///         alone; every one empty elsewhere. `payId`: the reference's commitment, 0 for none; `recordMode`: the record mode
    ///         signed, `ZetherTypes.TransferMode`.
    struct PqzSecondAuditorArgs {
        bytes32 auditorUA;
        uint64 auditorKeyVersion;
        uint8 auditorCheck;
        bytes32 secondAuditorUA;
        uint64 secondAuditorKeyVersion;
        bytes[] vSecondAuditor;
        bytes uFrom;
        IPqzToken.PqzOpening openingTo;
        IPqzToken.PqzOpening openingAuditor;
        IPqzToken.PqzOpening openingSecondAuditor;
        bytes32 payId;
        uint8 recordMode;
    }

    /// @notice What the merged payout with C adds to `PqzPoolWithdrawHidden` and `PqzPoolOutput` (SAU-0030, SAU-0033): C, the version
    ///         of its key the copy is made for, the reference's commitment (0 for none), C's copy of the payout in the packed form, and
    ///         on an opening token C's opening. `openingsHash` is then over the three openings, C's last.
    struct PqzPoolWithdrawHiddenSecondAuditorArgs {
        bytes32 secondAuditorUA;
        uint64 secondAuditorKeyVersion;
        bytes32 payId;
        bytes vSecondAuditor;
        IPqzToken.PqzOpening openingSecondAuditor;
    }

    /// @notice What step A with C adds to `PqzPoolWithdrawStepA`: C and the reference's commitment, both fixed here for step B.
    struct PqzPoolWithdrawStepASecondAuditorArgs {
        bytes32 secondAuditorUA;
        bytes32 payId;
    }

    /// @notice What step B with C adds to `PqzPoolWithdrawStepB` and `PqzPoolOutput`; C itself is step A's.
    struct PqzPoolWithdrawStepBSecondAuditorArgs {
        uint64 secondAuditorKeyVersion;
        bytes vSecondAuditor;
        IPqzToken.PqzOpening openingSecondAuditor;
    }

    /// @notice No C named; C has no key of the token's class and scope; the key C has now is not the version signed; C is the sender, a
    ///         payee or the token's auditor of the same payment (SAU-0004).
    error SecondAuditorRequired();
    error SecondAuditorKeyMissing(bytes32 secondAuditorUA);
    error SecondAuditorKeyMoved(bytes32 secondAuditorUA, uint64 signedVersion, uint64 currentVersion);
    error SecondAuditorAsParty(bytes32 secondAuditorUA);
    error RecordModeUnsupported(uint8 recordMode);
    /// @notice More payees with both auditors than this release was deployed for (SAU-0022).
    error SecondAuditorPayeesOverCap(uint256 payees, uint256 cap);

    /// @notice SAU-0035: what state keeps of C on the entry `ref`, every field 0 for an entry without C; `payId` alone between the two
    ///         steps of a pool payout with a reference. `index`: the entry's place in C's list; `stateCopy`: the token's auditor
    ///         has its copy; `pool`: a pool payout; `legs`: the recipients (a taxed payment: 2, or 3 with a hidden fee);
    ///         `form`: 1 transfer, 2 transfer on an opening token, 3 taxed, 4 pool payout, 5 taxed pool payout;
    ///         `landedBlock`: the landing's block; `keyVersion`: C's; `blob`: the op blob; `split`: a transfer in two blobs, the
    ///         later legs in `other` (SAU-0078).
    struct SecondAuditorRecord {
        bytes32 secondAuditorUA;
        uint64 index;
        bool stateCopy;
        bool pool;
        uint8 legs;
        uint8 form;
        uint64 landedBlock;
        bytes32 payId;
        uint64 keyVersion;
        address blob;
        bool split;
        address other;
    }

    /// @notice One leg as stored, each ciphertext in its packed form: `v` of the recipient `ua`, `vAuditor` of the token's
    ///         auditor, `vSecondAuditor` of C, all three under `u`; on an opening token each one's opening, `mlkemCt ‖ x25519Eph ‖
    ///         sealedSeed`. A copy the leg does not have is empty and its version 0: the token's auditor's without its copy, C's on
    ///         the tax leg and the fee leg of a taxed payment.
    struct SecondAuditorLeg {
        bytes32 ua;
        bytes u;
        bytes v;
        bytes vAuditor;
        bytes vSecondAuditor;
        bytes opening;
        bytes openingAuditor;
        bytes openingSecondAuditor;
        uint64 keyVersion;
        uint64 auditorKeyVersion;
        uint64 secondAuditorKeyVersion;
    }

    /// @notice The record of a step A made with C: the built record's fields, C, and the reference's commitment, 0 for none.
    struct PqzPoolStepASecondAuditorRecord {
        PqzPoolStepARecord stepA;
        bytes32 secondAuditorUA;
        bytes32 payId;
    }

    /// @notice A payment with C landed as entry `index` of C's list, under the entry reference `ref`; `pool`: a pool payout.
    event SecondAuditorNamed(bytes32 indexed secondAuditorUA, bytes32 indexed ref, uint64 index, bool pool);

    // ------------------------------------------------------------------ the transfer (SAU-0030)

    /// @notice A transfer to `t.legs.length` payees, 1, 2, 4 or 8 (one on an opening token), with C's copy on every leg; returns the
    ///         `entryRef`. `pqzAuth` is the holder's signature over `PqzSecondAuditorAuth`; relayed by the signed overload or
    ///         `executeMetaTransaction`. The token's auditor's copies follow the token's auditor mode, C having its own beside
    ///         them or alone. No rule of the token sees or can forbid C, a regulated kind's included (SAU-0036). One payee: `t.decoyFee` 0, whatever `minDecoyFee` is.
    function mtxConfidentialTransferSecondAuditor(
        IPqzToken.PqzMultiArgs calldata t,
        PqzSecondAuditorArgs calldata a,
        bytes calldata proof,
        IUARegistry.UASig calldata pqzAuth,
        bytes calldata accHint,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) external returns (bytes32 entryRef);

    /// @notice The statement the token builds for that call at this block, after its checks; `binding` 0 for a direct call.
    function transferSecondAuditorStatement(
        IPqzToken.PqzMultiArgs calldata t,
        PqzSecondAuditorArgs calldata a,
        bytes calldata accHint,
        bytes32 binding
    ) external view returns (bytes memory);

    /// @notice The most payees of a transfer with both auditors on this release, 1, 2, 4 or 8 (SAU-0022); C alone is not capped. A
    ///         release may name 8, but at `n2304-kmax4096` eight do not fit the 2^24 regular gas of a transaction (EIP-7825; measured
    ///         2026-12-31: direct 17.1 M, relayed 18.7 M): pay four and four.
    function secondAuditorBothMaxPayees() external view returns (uint256);

    // ------------------------------------------------------------------ C's records and list (SAU-0034, SAU-0035)

    function secondAuditorOf(bytes32 ref) external view returns (SecondAuditorRecord memory);
    /// @notice The number of payments that named `secondAuditorUA`, and the `ref` at `index`, 0 past the end.
    function secondAuditorEntryCount(bytes32 secondAuditorUA) external view returns (uint64);
    function secondAuditorEntryAt(bytes32 secondAuditorUA, uint64 index) external view returns (bytes32 ref);
    /// @notice A page of that list, at most 100 (`PageTooLarge`).
    function secondAuditorEntries(bytes32 secondAuditorUA, uint64 offset, uint64 limit)
        external
        view
        returns (bytes32[] memory);

    // ------------------------------------------------------------------ the stored entries (SAU-0038)

    /// @notice As `transferEntry`, of a payment with C: its record `R2`, or `keccak256(R2) ‖ memo` in commit-reveal; empty for any
    ///         other entry.
    function secondAuditorEntry(bytes32 ref) external view returns (bytes memory);
    /// @notice `keccak256(R2)`, 0 for any other entry.
    function secondAuditorCiphertextHash(bytes32 ref) external view returns (bytes32);
    /// @notice The op blob whole, and of a split transfer its second blob; empty for any other entry.
    function secondAuditorEntryBlob(bytes32 ref) external view returns (bytes memory main, bytes memory other);
    /// @notice Leg `leg`, in the order of the payment's own (a taxed one: the payee, the tax account, the fee payee).
    ///         `UnknownEntry` for an entry without C, `BadPayload` for a leg it does not have.
    function secondAuditorLeg(bytes32 ref, uint256 leg) external view returns (SecondAuditorLeg memory);

    // ------------------------------------------------------------------ the disclosure of an entry with C (SAU-0050)

    /// @notice C has no copy of the leg: the tax leg and the fee leg of a taxed payment.
    error NoSecondAuditorCopy(uint8 leg);

    /// @notice As `disclosureStatement`, of an entry with C, which that view answers as unknown. `kind`: 0 `SENDER_S`, 1 `RECEIVER_X`,
    ///         2 `AUDITOR` (an entry with the token's auditor's copies) under the token's own id, and 3 `SECOND_AUDITOR`, C's
    ///         opening of its copy, under `PQZL_AUD2_ID` with an op tag of its own; on an opening token 0 alone (`OpUnsupported`).
    ///         `keyVersion`: the registered key the opening is checked against, for kind 3 the version the entry records and no
    ///         other (`KeyVersionUnknown`). `UnknownEntry` for an entry without C.
    function disclosureSecondAuditorStatement(
        bytes32 entryRef,
        uint256 leg,
        uint256 amount,
        uint8 kind,
        uint64 keyVersion
    ) external view returns (bytes memory);
    /// @notice As `verifyTransferAmount`: whether `proof` opens leg `leg` to `amount`. False for an empty proof, an entry without C,
    ///         no such leg, no such copy of the token's auditor, `kind` above 3 and `amount` from 2^64; the three errors above
    ///         are not made false. An `OFFCHAIN` token needs the verdict (`PqzVerdictRequired`).
    function verifyTransferAmountSecondAuditor(
        bytes32 entryRef,
        uint256 leg,
        uint256 amount,
        uint8 kind,
        uint64 keyVersion,
        bytes calldata proof
    ) external view returns (bool);
    /// @notice The same with the verifier's verdict, which on an `OFFCHAIN` token carries the statement's own id: the token's for
    ///         kinds 0 to 2, `PQZL_AUD2_ID` for kind 3; a `PRECOMPILE` token ignores it.
    function verifyTransferAmountSecondAuditor(
        bytes32 entryRef,
        uint256 leg,
        uint256 amount,
        uint8 kind,
        uint64 keyVersion,
        bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) external view returns (bool);

    // ------------------------------------------------------------------ the pool (SAU-0033, SAU-0038)

    /// @notice The merged hidden payout with C's copy. As `IPqzPool.mtxPoolWithdrawHidden`: unsigned, sent by anyone or by
    ///         `w.relayer` alone; `ctx` binds C, the version of its key and the reference, so nobody who sees the call changes them.
    ///         An `OFFCHAIN` verdict names `poolSecondAuditorPsid()`.
    function mtxPoolWithdrawHiddenSecondAuditor(
        PqzPoolWithdrawHidden calldata w,
        PqzPoolOutput calldata out,
        PqzPoolWithdrawHiddenSecondAuditorArgs calldata a,
        bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) external;
    /// @notice The statement that call verifies; no state check.
    function poolWithdrawHiddenSecondAuditorStatement(
        PqzPoolWithdrawHidden calldata w,
        PqzPoolOutput calldata out,
        PqzPoolWithdrawHiddenSecondAuditorArgs calldata a
    ) external view returns (bytes memory);

    /// @notice Step A of a payout with C, as `IPqzPool.mtxPoolWithdrawStepA`. Its proof is the built step A's, under the built id
    ///         `poolPsid()`, over another `ctx`. C is public from here on and has no entry in its list before step B; only the two
    ///         steps B with C end this record. A reference of 0 allows no envelope at a taxed step B.
    function mtxPoolWithdrawStepASecondAuditor(
        PqzPoolWithdrawStepA calldata w,
        PqzPoolWithdrawStepASecondAuditorArgs calldata a,
        bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) external;
    /// @notice The statement that call verifies; no state check.
    function poolStepASecondAuditorStatement(
        PqzPoolWithdrawStepA calldata w,
        PqzPoolWithdrawStepASecondAuditorArgs calldata a
    ) external view returns (bytes memory);

    /// @notice Step B of that payout, as `IPqzPool.mtxPoolWithdrawStepB`: C and the reference are the record's. A key that moved
    ///         (`StaleKeyVersion`, `SecondAuditorKeyMoved`) or equal key bytes (`KeyReused`) consume nothing: prove step B again.
    ///         `PoolStepAUnknown` for a step A without C. An `OFFCHAIN` verdict names `poolSecondAuditorPsid()`.
    function mtxPoolWithdrawStepBSecondAuditor(
        PqzPoolWithdrawStepB calldata b,
        PqzPoolOutput calldata out,
        PqzPoolWithdrawStepBSecondAuditorArgs calldata a,
        bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) external;
    /// @notice The statement that call verifies over the record of `b.nullifier`; no state check.
    function poolStepBSecondAuditorStatement(
        PqzPoolWithdrawStepB calldata b,
        PqzPoolOutput calldata out,
        PqzPoolWithdrawStepBSecondAuditorArgs calldata a
    ) external view returns (bytes memory);

    /// @notice The step-A records made with C at `poolSpends`'s positions `from` .. `from + count` (at most 100, `PageTooLarge`), an
    ///         empty element where the spend is of another kind; and `spendCount`. A wallet's recovery reads this page: a read
    ///         by its own nullifier tells the node which spend is its own.
    function poolSecondAuditorSpends(uint64 from, uint64 count)
        external
        view
        returns (PqzPoolStepASecondAuditorRecord[] memory records, uint64 spendCount);
    /// @notice The same record by its nullifier, for a reader that names a public payout.
    function poolStepASecondAuditor(PqzPoolDigest calldata nullifier)
        external
        view
        returns (PqzPoolStepASecondAuditorRecord memory);

    // ------------------------------------------------------------------ the proof system ids (SAU-0025)

    /// @notice The id of the transfer and the taxed payment with C on this token, 0 on a token whose own proofs are PQZH's: no
    ///         relation with C exists there.
    function secondAuditorPsid() external view returns (bytes32);
    /// @notice The id of the pool's payouts with C, 0 without a pool.
    function poolSecondAuditorPsid() external view returns (bytes32);
}

/// @title The same on the taxed payments (kinds 12 and 13).
/// @notice **UNAUDITED.** C has a copy of the payee's leg alone (SAU-0002).
interface IPqzSecondAuditorTax {
    /// @notice What a taxed payment with C adds to `IPqzTaxedPayment.PqzPayWithTaxArgs` (SAU-0030). The token's auditor as the
    ///         built entries name it; C, its key version, its copy of the payee's leg and, on an opening token alone, its opening.
    ///         `uTax`: the `u` of the second group of the form in two groups (SAU-0024), which carries the fee leg too: `uFee` is
    ///         empty there, and `uTax` in every other form. The reference is the args' `payId`, the record mode the token's.
    struct PqzTaxSecondAuditorArgs {
        bytes32 auditorUA;
        uint64 auditorKeyVersion;
        uint8 auditorCheck;
        bytes32 secondAuditorUA;
        uint64 secondAuditorKeyVersion;
        bytes vNetSecondAuditor;
        bytes uTax;
        IPqzToken.PqzOpening openingSecondAuditor;
    }

    /// @notice `IPqzTaxedPayment.mtxConfidentialPayWithTax` with C: op 19, the same hooks, terms and event; `pqzAuth` signs
    ///         `PqzTaxSecondAuditorAuth` (SAU-0031) under the twin's purpose. Relayed by its signed overload or `mtxExecute`; in no
    ///         batch.
    function mtxConfidentialPayWithTaxSecondAuditor(
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        PqzTaxSecondAuditorArgs calldata a,
        bytes calldata proof,
        IUARegistry.UASig calldata pqzAuth,
        bytes calldata accHint,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) external returns (bytes32);
    /// @notice The statement that call proves at this block; `binding` 0 for a direct call, else the relaying envelope's.
    function taxSecondAuditorStatement(
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        PqzTaxSecondAuditorArgs calldata a,
        bytes32 binding
    ) external view returns (bytes memory);

    /// @notice The taxed step B of a payout whose step A named C (SAU-0039), as `IPqzPoolTax.mtxPoolPayWithTax`: the payee, C and the
    ///         reference are the record's. The shape is the token's: `out.uFee` with a fee leg of its own group, `out.uTax` in a split
    ///         one, each empty elsewhere (`BadPayload`). An `OFFCHAIN` verdict names `poolTaxSecondAuditorPsid()`.
    function mtxPoolPayWithTaxSecondAuditor(
        PqzPoolPayWithTaxSecondAuditor calldata b,
        PqzPoolTaxSecondAuditorOutput calldata out,
        bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) external;
    /// @notice The statement that call verifies over the record of `b.nullifier`; no state check.
    function poolPayWithTaxSecondAuditorStatement(
        PqzPoolPayWithTaxSecondAuditor calldata b,
        PqzPoolTaxSecondAuditorOutput calldata out
    ) external view returns (bytes memory);

    /// @notice A taxed payment with C (`form` 3 or 5): its main blob, the twin's record (`record.other` the second blob) and the
    ///         versions of its landing, as `IPqzTaxedPayment.taxedEntry`; `split`: the second blob holds the tax leg too, under a
    ///         `u` of its own. Every field is 0 for any other entry.
    function secondAuditorTaxedEntry(bytes32 ref)
        external
        view
        returns (
            address blob,
            bool split,
            IPqzTaxedPayment.TaxedBlobView memory record,
            IPqzTaxedPayment.TaxedLanding memory landing
        );
    /// @notice The id of the pool's taxed payout with C, 0 without a pool.
    function poolTaxSecondAuditorPsid() external view returns (bytes32);
}
