// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

/// @title The Zether pool's interface (anonymity contract spec §5): its errors so far; the entries, views and events
///        come with their tasks. UNAUDITED.
interface IZetherPool {
    /// ZAP-25: the association path does not lead to the current association root (a deposit moved it; retry).
    error AssociationPathStale();
    /// ZAP-9: the verifier set serves bytes for `circuitId` whose sha256 is not the release's pinned digest.
    error PoolKeyDigest(uint8 circuitId);
    /// ZAP-39: the deposit's Σ link.
    error BadSigma();
    /// ZAP-40: the auditor link.
    error BadAuditorLink();
    /// ZAP-65: the hidden credit's Σ link.
    error BadCreditSigma();
    /// ZAP-67: an opening PoK.
    error BadOpeningPok();
    /// PWR-2: a probe without the gas of its whole price (the factory's signature and selector, one error).
    error ProbeGasLow(uint256 gasLeft);
}
