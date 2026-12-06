// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IFactoryToken} from "../../factory/IFactoryToken.sol";
import {IZetherToken} from "../IZetherToken.sol";
import {ZetherPoolTypes} from "./ZetherPoolTypes.sol";

/// @title The Zether pool's interface (anonymity contract spec §5): its errors and views so far; the entries, the other
///        views and the events come with their tasks. On the faces of kinds 2, 3, 10, 11, run by module O. UNAUDITED.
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
    /// ZAP-55: a delivery neither the empty form nor well formed (`kemScheme` 1, 1,600 / 93 / 49-or-0 B).
    error DeliveryMalformed();
    /// ZAP-2: `CUSTOM` with `depositProofSystem = 1` (LegoGroth16, circuit 19) on a release that does not build it.
    error DepositProofSystemNotBuilt();
    /// A pool entry on a token whose pool is off (ZAP-1).
    error PoolDisabled();
    /// PWR-2: a probe without the gas of its whole price (the factory's signature and selector, one error).
    error ProbeGasLow(uint256 gasLeft);

    /// ZAP-66: the resolved state of ZAP-1, fixed for the token's life; false on a token without a pool.
    function poolOn() external view returns (bool);
    /// ZAP-66: the resolved configuration (`mode` 2 when off, 1 when a field is set, else 0).
    function poolConfig() external view returns (IFactoryToken.ZetherPoolConfig memory);
    /// ZAP-66: the sink key `H_pool` (ZAP-5); `O` when off.
    function poolSink() external view returns (IZetherToken.G1 memory);
    /// ZAP-66: the pool constant (ZAP-6); 0 when off.
    function poolId() external view returns (uint256);
    /// ZAP-11, ZAP-66: the delivery records `from` .. `from + n` (n ≤ 100, else `PageTooLarge`), each read from state.
    function poolDeliveries(uint32 from, uint32 n)
        external
        view
        returns (ZetherPoolTypes.ZetherPoolDeliveryRecord[] memory);
    /// ZAP-66: the number of delivery records.
    function poolDeliveryCount() external view returns (uint64);
}
