// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {ZetherPoolTypes} from "./ZetherPoolTypes.sol";

/// @title The taxed payment from the anonymity pool (spec 2026-12-22-zether-pool-taxed-payment.md §4; kinds 10 and 11 with the
///        pool). **UNAUDITED.** The errors it does not declare are `IZetherPool`'s, `IZetherTaxToken`'s and
///        `IConfidentialTax`'s.
interface IZetherPoolTax {
    /// @notice ZPX-0011 step 7: the link of the credit to the note's proof, or one of its range proofs.
    error BadTaxSigma();

    /// @notice ZPX-0012: a taxed withdraw landed; no amount but the public fee. Every field but `relayer` is in state.
    event PoolPaidWithTax(
        bytes32 indexed nullifier,
        bytes32 indexed payee,
        bytes32 indexed taxAccount,
        bytes32 feePayee,
        bytes32 relayer,
        uint64 fee,
        uint32 changeIndex,
        bytes32 payId,
        uint8 taxClass
    );

    /// @notice ZPX-0010 to ZPX-0012: spends a pool note into two or three hidden credits, the payee's, the tax account's and a
    ///         fee payee's, of which the proofs show that the tax and the hidden fee follow the terms in force. Unsigned and sent
    ///         by anyone: the note's proof over `ctx` (ZPX-0003), which holds every public word, is the authority; `p.fee` is
    ///         public, to `p.relayer`. An envelope is empty (its version 0) or 1,680 bytes, `splitMemo` 24 bytes. A field its
    ///         form does not use is empty, 0 or `O` (`BadPayload`).
    function mtxPoolPayWithTax(
        ZetherPoolTypes.ZetherPoolPayWithTax calldata p,
        ZetherPoolTypes.ZetherPoolTaxCredit calldata credit,
        ZetherPoolTypes.ZetherPoolTaxSigma calldata sigma,
        bytes calldata rangeProofs,
        bytes calldata envelopePayee,
        bytes calldata envelopeTax,
        bytes calldata splitMemo,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link,
        bytes calldata proof
    ) external;

    /// @notice The taxed records at `poolSpends`'s positions `from` .. `from + n` (n ≤ 100, else `PageTooLarge`), an empty element
    ///         where the spend is of another kind; the number of spends.
    function poolTaxedSpends(uint32 from, uint32 n)
        external
        view
        returns (ZetherPoolTypes.ZetherPoolTaxedSpend[] memory spends, uint64 spendCount);

    /// @notice One nullifier's element of that page. For a check of values public in a job, never a wallet's recovery: a read by
    ///         a wallet's own nullifier tells the node which spends are its own.
    function poolTaxed(bytes32 nf) external view returns (ZetherPoolTypes.ZetherPoolTaxedSpend memory);
}
