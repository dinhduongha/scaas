// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IPqzTaxedPayment} from "./IPqzTaxedPayment.sol";
import {PqzPoolDigest, PqzPoolStepARecord} from "./pool/PqzPoolTypes.sol";

/// @title A second auditor C on a PQZ payment (spec 2026-12-27-second-auditor.md; kinds 4, 5, 12 and 13): the payer names one UA per
///        payment, which reads that payment's amount beside the token's own auditor or without it.
/// @notice **UNAUDITED.** Every reader of an entry takes `secondAuditorOf` first: a stored form with C is no built one's, and
///         no reader tells the two apart by a length (SAU-0038).
interface IPqzSecondAuditor {
    /// @notice SAU-0035: what state keeps of C on the entry `ref`, every field 0 for an entry without C; `payId` alone between the two
    ///         steps of a pool payout with a reference. `index`: the entry's place in C's list; `stateCopy`: the token's auditor
    ///         has its copy; `pool`: a pool payout; `legs`: the recipients (a taxed payment: 2, or 3 with a hidden fee);
    ///         `form`: 1 transfer, 2 transfer on an opening token, 3 taxed, 4 pool payout, 5 taxed pool payout;
    ///         `landedBlock`: the landing's block; `keyVersion`: C's; `blob`: the op blob.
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
    /// @notice The op blob whole; empty for any other entry.
    function secondAuditorEntryBlob(bytes32 ref) external view returns (bytes memory);
    /// @notice Leg `leg`, in the order of the payment's own (a taxed one: the payee, the tax account, the fee payee).
    ///         `UnknownEntry` for an entry without C, `BadPayload` for a leg it does not have.
    function secondAuditorLeg(bytes32 ref, uint256 leg) external view returns (SecondAuditorLeg memory);

    // ------------------------------------------------------------------ the pool (SAU-0033, SAU-0038)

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
