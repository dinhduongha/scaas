// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IZetherToken} from "./IZetherToken.sol";
import {IZetherTaxToken} from "./IZetherTaxToken.sol";
import {ZetherPoolTypes} from "./pool/ZetherPoolTypes.sol";

/// @title A second auditor C on a Zether payment (spec 2026-12-27-second-auditor.md; kinds 2, 3, 10 and 11): the payer names one
///        UA per payment, which reads that payment's amount beside the token's own auditor or without it.
/// @notice **UNAUDITED.** Each entry takes the structs of the built entry it stands beside, unchanged, and one struct of its own
///         with every field this spec adds and the token's auditor's fields (SAU-0030). The errors it does not declare are the
///         built interfaces'.
interface IZetherSecondAuditor {
    /// @notice The transfer's own struct: C's copy `C_aud2_j` per leg in leg order; the token's auditor and its check flag as on
    ///         `IZetherToken.mtxConfidentialTransfer`, both 0 without its copies; C; the payment reference's commitment (0 for
    ///         none); `recordMode` 0 commit-reveal (`t.sealedMemo` set), 1 the full record in state.
    struct ZetherSecondAuditorArgs {
        IZetherToken.G1[] cAud2;
        bytes32 auditorUA;
        uint8 auditorCheck;
        bytes32 secondAuditorUA;
        bytes32 payId;
        uint8 recordMode;
    }

    /// @notice The pool's hidden withdraw's own struct: C, the reference's commitment, C's copy `cWa2` of the credit and its
    ///         commitment `a6` in the credit's link.
    struct ZetherPoolWithdrawHiddenSecondAuditorArgs {
        bytes32 secondAuditorUA;
        bytes32 payId;
        IZetherToken.G1 cWa2;
        IZetherToken.G1 a6;
    }

    /// @notice SAU-0035: what state keeps of C on the entry `ref`, every field 0 for an entry without C. `index`: the entry's place in
    ///         C's list; `stateCopy`: the token's auditor has its copy; `pool`: `ref` is a pool spend's nullifier; `legs`: the
    ///         recipients (a taxed payment: 2, or 3 with a hidden fee); `form`: 1 transfer, 3 taxed, 4 pool withdraw, 5 taxed
    ///         from the pool; `landedBlock`: the landing's block.
    struct SecondAuditorRecord {
        bytes32 secondAuditorUA;
        uint64 index;
        bool stateCopy;
        bool pool;
        uint8 legs;
        uint8 form;
        uint64 landedBlock;
        bytes32 payId;
    }

    /// @notice SAU-0038: a hidden withdraw's credit with C, as `ZetherPoolTypes.ZetherPoolCreditRecord` and C's copy; `auditorKey`
    ///         empty without the token's auditor's copy (`cWa = O`).
    struct ZetherPoolCreditSecondAuditorRecord {
        IZetherToken.G1 yRcpt;
        IZetherToken.G1 cW;
        IZetherToken.G1 dW;
        IZetherToken.G1 cWa;
        IZetherToken.G1 dWa;
        IZetherToken.G1 cWa2;
        uint32 keyEpoch;
        bytes auditorKey;
    }

    /// @notice A payment with C landed as entry `index` of C's list; `ref` the `entryRef`, or with `pool` the spend's nullifier.
    event SecondAuditorNamed(bytes32 indexed secondAuditorUA, bytes32 indexed ref, uint64 index, bool pool);

    /// @notice An entry of this interface without C: such a payment has the built entry.
    error SecondAuditorRequired();
    /// @notice C has no Zether key: not registered as one, not on the token's list, not the shared auditor.
    error SecondAuditorKeyMissing(bytes32 secondAuditorUA);
    /// @notice C is a party of the payment it is named on, or the auditor of its other copy.
    error SecondAuditorAsParty(bytes32 secondAuditorUA);
    /// @notice A record mode above 1, or the full record on a `COMPACT` token.
    error RecordModeUnsupported(uint8 recordMode);

    // ------------------------------------------------------------------ the transfer (SAU-0030)

    /// @notice A transfer to `t.legs.length` recipients, one or more, with C's copy on every leg; returns the `entryRef`. The proof is
    ///         the only authority; relayed by the signed overload, `mtxExecute` or `executeMetaTransaction`. One entry serves
    ///         both record modes and both disclosure modes; the token's auditor's copies follow the token's auditor mode, C
    ///         having its own beside them or alone. One payee: `t.decoyFee` 0, whatever `minDecoyFee` is.
    function mtxConfidentialTransferSecondAuditor(
        IZetherToken.ZetherMulti calldata t,
        ZetherSecondAuditorArgs calldata a,
        bytes calldata proof
    ) external returns (bytes32 entryRef);

    /// @notice The statement the token builds for that call at this block, after its cheap checks; `envelopeBinding` 0 for a direct
    ///         call, whose binding is then the digest of the token's auditor and its check flag (SAU-0031).
    function transferSecondAuditorStatement(
        IZetherToken.ZetherMulti calldata t,
        ZetherSecondAuditorArgs calldata a,
        bytes32 envelopeBinding
    ) external view returns (bytes memory);

    /// @notice The pool's hidden withdraw with C's copy of the credit. As `IZetherPool.mtxPoolWithdrawHidden`: unsigned, sent by
    ///         anyone; C and the reference's commitment are in the statement digest, whose `mod r` is the proof's `ctx`. The credit's
    ///         `cWa` and the link's `a4` are `O` without the token's auditor's copy, `dWa` and `a3` never. `BadCredit`: `dW`,
    ///         `cCpW`, `dWa` or `cWa2` is `O`.
    function mtxPoolWithdrawHiddenSecondAuditor(
        ZetherPoolTypes.ZetherPoolWithdrawHidden calldata w,
        ZetherPoolTypes.ZetherPoolCredit calldata credit,
        ZetherPoolWithdrawHiddenSecondAuditorArgs calldata a,
        ZetherPoolTypes.ZetherPoolCreditSigma calldata sigma,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link,
        bytes calldata proof
    ) external;

    /// @notice The statement digest of that call at this block, after its checks but the parties' that the token itself makes
    ///         (`PAUSE`, the recipient, the relayer): what the proof (`mod r`), the credit's link, the auditor link and the opening
    ///         proofs are made for. It reads no member of a proof made for it (`a.a6`; of `link` all but `cA`, `dA`, `cCp`).
    function poolWithdrawHiddenSecondAuditorStatement(
        ZetherPoolTypes.ZetherPoolWithdrawHidden calldata w,
        ZetherPoolTypes.ZetherPoolCredit calldata credit,
        ZetherPoolWithdrawHiddenSecondAuditorArgs calldata a,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link
    ) external view returns (bytes32 digest);

    // ------------------------------------------------------------------ C's records and list (SAU-0034, SAU-0035)

    /// @notice C on the entry `ref`. Every reader of an entry takes it first: a stored form with C is no built one's.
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

    /// @notice The record `R2` of a transfer or a taxed payment with C, whole in both record modes; empty for any other entry.
    ///         A transfer's: `salt(16) ‖ 0x02 ‖ (Y_tj ‖ C_out_j ‖ D_out ‖ C_aud_j ‖ D_aud_j ‖ C_aud2_j)_j`; a taxed payment's:
    ///         `salt(16) ‖ 0x03`, the payee's leg with its six points, then the tax leg and a hidden fee's with the first five.
    function secondAuditorEntry(bytes32 ref) external view returns (bytes memory);
    /// @notice The sender's memo beside it, as `transferMemo`.
    function secondAuditorMemo(bytes32 ref) external view returns (bytes memory);
    /// @notice The credit of the hidden withdraw `nf` with C, for a reader that names a public payout. A wallet's recovery reads
    ///         the page: a read by its own nullifier tells the node which spend is its own.
    function poolCreditSecondAuditor(bytes32 nf) external view returns (ZetherPoolCreditSecondAuditorRecord memory);
    /// @notice Those credits at `poolSpends`'s positions `from` .. `from + n` (n ≤ 100, else `PageTooLarge`), an empty element where
    ///         the spend is of another kind; the number of spends.
    function poolCreditSecondAuditorSpends(uint32 from, uint32 n)
        external
        view
        returns (ZetherPoolCreditSecondAuditorRecord[] memory credits, uint64 spendCount);
}

/// @title The same on the taxed payments (kinds 10 and 11).
/// @notice **UNAUDITED.** C has a copy of the payee's leg alone (SAU-0002).
interface IZetherSecondAuditorTax {
    /// @notice The taxed payment's own struct: C's copy of the payee's leg; the token's auditor and its check flag; C. The record
    ///         mode is the twin's one, `payId` the twin's field.
    struct ZetherTaxSecondAuditorArgs {
        IZetherToken.G1 cAud2;
        bytes32 auditorUA;
        uint8 auditorCheck;
        bytes32 secondAuditorUA;
    }

    /// @notice The pool's taxed payment's own struct: C, its copy `cA2` of the payee's leg and its commitment `a7` in the link;
    ///         then three parameters of the twin, which do not compile beside it (SAU-0030).
    struct ZetherPoolPayWithTaxSecondAuditorArgs {
        bytes32 secondAuditorUA;
        IZetherToken.G1 cA2;
        IZetherToken.G1 a7;
        bytes envelopePayee;
        bytes envelopeTax;
        bytes splitMemo;
    }

    /// @notice The taxed payment with C's copy on the payee's leg; returns the `entryRef`. As
    ///         `IZetherTaxToken.mtxConfidentialPayWithTax`: relayed by the signed overload, `mtxExecute` or
    ///         `executeMetaTransaction`, never in a batch, one stored form.
    function mtxConfidentialPayWithTaxSecondAuditor(
        IZetherTaxToken.ZetherTaxPay calldata t,
        ZetherTaxSecondAuditorArgs calldata a,
        bytes calldata proof
    ) external returns (bytes32 entryRef);

    /// @notice The statement the token builds for that call at this block, after its cheap checks but the tax configuration's;
    ///         `envelopeBinding` as on `IZetherSecondAuditor.transferSecondAuditorStatement`.
    function taxSecondAuditorStatement(
        IZetherTaxToken.ZetherTaxPay calldata t,
        ZetherTaxSecondAuditorArgs calldata a,
        bytes32 envelopeBinding
    ) external view returns (bytes memory);

    /// @notice The pool's taxed payment with C's copy on the payee's leg. As `IZetherPoolTax.mtxPoolPayWithTax`: unsigned, sent by
    ///         anyone; C is in the statement digest. Without the token's auditor's copies the net leg keeps `dA` and `a3`, every
    ///         other `cA`, `dA`, `a3`, `a4` is `O`. `BadCredit`: `dW`, `cCpW`, the net leg's `dA` or `cA2` is `O`.
    function mtxPoolPayWithTaxSecondAuditor(
        ZetherPoolTypes.ZetherPoolPayWithTax calldata p,
        ZetherPoolTypes.ZetherPoolTaxCredit calldata credit,
        ZetherPoolPayWithTaxSecondAuditorArgs calldata a,
        ZetherPoolTypes.ZetherPoolTaxSigma calldata sigma,
        bytes calldata rangeProofs,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link,
        bytes calldata proof
    ) external;

    /// @notice The statement digest of that call at this block, as `IZetherSecondAuditor.poolWithdrawHiddenSecondAuditorStatement`;
    ///         neither the tax configuration nor the fee leg's part of the link is checked.
    function poolPayWithTaxSecondAuditorStatement(
        ZetherPoolTypes.ZetherPoolPayWithTax calldata p,
        ZetherPoolTypes.ZetherPoolTaxCredit calldata credit,
        ZetherPoolPayWithTaxSecondAuditorArgs calldata a,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link
    ) external view returns (bytes32 digest);

    /// @notice The tax record of the taxed payment `ref` with C, `fromUA` and `sendCounter` from the entry's origin; empty for any
    ///         other entry. `IZetherTaxToken.taxedEntry` answers such a payment with `taxClass` 0.
    function secondAuditorTaxedEntry(bytes32 ref) external view returns (IZetherTaxToken.TaxedEntry memory);
    /// @notice Its envelope of `role`, as `IZetherTaxToken.payEnvelope`.
    function secondAuditorPayEnvelope(bytes32 ref, uint8 role)
        external
        view
        returns (bytes memory envelope, uint64 kemVersion);
    /// @notice The records of the pool's taxed payment `nf` with C, as `IZetherPoolTax.poolTaxed` gives a payment's without: leg 0
    ///         of `creditRecord` is `Y ‖ c ‖ dW ‖ cA ‖ dA ‖ cA2` (768 B); `auditorKey` empty without the token's auditor's copies.
    function poolTaxedSecondAuditor(bytes32 nf) external view returns (ZetherPoolTypes.ZetherPoolTaxedSpend memory);
    /// @notice Those records at `poolSpends`'s positions, as `IZetherPoolTax.poolTaxedSpends`.
    function poolTaxedSecondAuditorSpends(uint32 from, uint32 n)
        external
        view
        returns (ZetherPoolTypes.ZetherPoolTaxedSpend[] memory spends, uint64 spendCount);
}
