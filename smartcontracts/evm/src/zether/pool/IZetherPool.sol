// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IFactoryToken} from "../../factory/IFactoryToken.sol";
import {IUARegistry} from "../../ua/IUARegistry.sol";
import {IZetherToken} from "../IZetherToken.sol";
import {ZetherPoolTypes} from "./ZetherPoolTypes.sol";

/// @title The Zether pool's interface (anonymity contract spec §5): its errors and views so far; the entries, the other
///        views and the events come with their tasks. On the faces of kinds 2, 3, 10, 11, run by module O. UNAUDITED.
interface IZetherPool {
    /// ZAP-0025: the association path does not lead to the current association root (a deposit moved it; retry).
    error AssociationPathStale();
    /// ZAP-0009: the verifier set serves bytes for `circuitId` whose sha256 is not the release's pinned digest.
    error PoolKeyDigest(uint8 circuitId);
    /// ZAP-0039: the deposit's Σ link.
    error BadSigma();
    /// ZAP-0040: the auditor link.
    error BadAuditorLink();
    /// ZAP-0065: the hidden credit's Σ link.
    error BadCreditSigma();
    /// ZAP-0067: an opening PoK.
    error BadOpeningPok();
    /// ZAP-0055: a delivery neither the empty form nor well formed (`kemScheme` 1, 1,600 / 93 / 49-or-0 B).
    error DeliveryMalformed();
    /// ZAP-0002: `CUSTOM` with `depositProofSystem = 1` (LegoGroth16, circuit 19) on a release that does not build it.
    error DepositProofSystemNotBuilt();
    /// A pool entry on a token whose pool is off (ZAP-0001).
    error PoolDisabled();
    /// §5's common check: `block.number > validUntilBlock` (the PQZ tokens' error and selector).
    error Expired(uint256 validUntilBlock);
    /// ZAP-0017: a public deposit on a pool without denominations.
    error PublicDepositsOff();
    /// ZAP-0017: a denomination not in the pool's list.
    error DenominationUnknown();
    /// ZAP-0017: `nonce` is not the depositor's `poolNonce`.
    error PoolNonce();
    /// ZAP-0010: the computed label has a record already.
    error LabelTaken();
    /// A pool word not below the BLS12-381 group order `r` (`PoseidonBls`'s error and selector).
    error NotAField();

    /// ZAP-0016, ZAP-0018: a deposit landed; `source` 1 hidden (`entryRef` the transfer's), 2 public (`entryRef` 0).
    event PoolDeposited(
        bytes32 indexed label, bytes32 indexed depositor, uint32 leafIndex, uint8 source, bytes32 entryRef
    );

    /// ZAP-0017, ZAP-0018 (§5.2): a public deposit of `denomination` by `depositor`, signed by it over
    /// `ZetherPoolDepositPublic`; returns the label (ZAP-0024).
    function mtxPoolDepositPublic(
        bytes32 depositor,
        uint64 denomination,
        bytes32 rightPair,
        bytes16 salt,
        uint64 nonce,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        uint64 validUntilBlock,
        IUARegistry.UASig calldata auth
    ) external returns (bytes32 label);
    /// ZAP-0015 (2): a hidden deposit's transfer with a decoy fee (one leg, no decoy).
    error PoolDecoyFee();

    /// ZAP-0015, ZAP-0016 (§5.1): a hidden deposit, the transfer `t` (one leg, to the sink `H_pool`, under the pool
    /// `opTag`, its binding the statement digest) and the note's leaf with its deposit proof, Σ link and opening PoK,
    /// signed by the depositor Zether UA over `ZetherPoolDepositHidden`; returns the label (ZAP-0024).
    function mtxPoolDepositHidden(
        IZetherToken.ZetherMulti calldata t,
        bytes calldata transferProof,
        bytes32 leaf,
        ZetherPoolTypes.ZetherPoolSigma calldata sigma,
        bytes calldata depositProof,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        uint64 validUntilBlock,
        IUARegistry.UASig calldata auth
    ) external returns (bytes32 label);
    /// PWR-0002: a probe without the gas of its whole price (the factory's signature and selector, one error).
    error ProbeGasLow(uint256 gasLeft);

    /// ZAP-0066: the resolved state of ZAP-0001, fixed for the token's life; false on a token without a pool.
    function poolOn() external view returns (bool);
    /// ZAP-0066: the resolved configuration (`mode` 2 when off, 1 when a field is set, else 0).
    function poolConfig() external view returns (IFactoryToken.ZetherPoolConfig memory);
    /// ZAP-0066: the sink key `H_pool` (ZAP-0005); `O` when off.
    function poolSink() external view returns (IZetherToken.G1 memory);
    /// ZAP-0066: the pool constant (ZAP-0006); 0 when off.
    function poolId() external view returns (uint256);
    /// ZAP-0011, ZAP-0066: the delivery records `from` .. `from + n` (n ≤ 100, else `PageTooLarge`), each read from state.
    function poolDeliveries(uint32 from, uint32 n)
        external
        view
        returns (ZetherPoolTypes.ZetherPoolDeliveryRecord[] memory);
    /// ZAP-0066: the number of delivery records.
    function poolDeliveryCount() external view returns (uint64);
    /// ZAP-0010, ZAP-0066: the record of `label` (all zero when none).
    function poolDeposit(bytes32 label) external view returns (ZetherPoolTypes.ZetherPoolDepositRecord memory);
    /// ZAP-0017: the next public-deposit nonce of `ua`.
    function poolNonce(bytes32 ua) external view returns (uint64);
    /// ZAP-0007, ZAP-0066: the note leaves `from` .. `from + n` (n ≤ 100, else `PageTooLarge`).
    function poolLeaves(uint32 from, uint32 n) external view returns (bytes32[] memory);
    /// ZAP-0007: the note tree's next index.
    function poolNextIndex() external view returns (uint64);
    /// ZAP-0007: the ring of the last 30 note roots (slot `k mod 30` holds the k-th pushed) and the number pushed.
    function poolRoots() external view returns (bytes32[30] memory roots, uint64 rootCount);
    /// ZAP-0012, ZAP-0066: the number of deposits (`depositLabels.length`).
    function poolDepositCount() external view returns (uint64);
}
