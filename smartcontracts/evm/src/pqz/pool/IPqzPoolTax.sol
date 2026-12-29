// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IPqzToken} from "../IPqzToken.sol";
import {PqzPoolDigest, PqzPoolPayWithTax, PqzPoolTaxOutput} from "./PqzPoolTypes.sol";

/// @title The pool's taxed payment of the kinds 12 and 13 (spec 2026-12-22-pqz-pool-taxed-payment.md §7, PPX-0040 to
///        PPX-0046): a second form of the two-step hidden withdraw's step B that splits the recorded value into the payee's net
///        amount, a hidden tax and, when a fee payee is named, a hidden relayer fee, under one proof of op 17. **UNAUDITED.**
interface IPqzPoolTax {
    /// @notice PPX-0045: the taxed step B of nullifier `nf` landed; no amount but the public `feeB`. `feeBlob` 0 where the fee
    ///         leg is in `blob` or absent.
    event PoolPaidWithTax(
        PqzPoolDigest nf,
        bytes32 indexed payee,
        bytes32 indexed taxAccount,
        bytes32 feePayee,
        uint64 feeB,
        bytes32 payId,
        uint8 taxClass,
        address blob,
        address feeBlob
    );

    /// @notice Pays the step-A record of `b.nullifier` taxed; anyone sends it, or `b.relayer` alone when named. Unsigned: the
    ///         proof of the recorded value binds every field through `ctx`. Open under `PAUSE`, and after feature 23 was
    ///         disabled while a class is live. `pqzVerdict` (an `OFFCHAIN` token) names `poolTaxPsid()`.
    function mtxPoolPayWithTax(
        PqzPoolPayWithTax calldata b,
        PqzPoolTaxOutput calldata out,
        bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) external;

    /// @notice The statement `mtxPoolPayWithTax` verifies for the same arguments; no authorization or state check.
    function poolPayWithTaxStatement(PqzPoolPayWithTax calldata b, PqzPoolTaxOutput calldata out)
        external
        view
        returns (bytes memory);

    /// @notice PPX-0011: the proof system id of the taxed payment, by the pool's `hashMatrix`; 0 without a pool.
    function poolTaxPsid() external view returns (bytes32);
}
