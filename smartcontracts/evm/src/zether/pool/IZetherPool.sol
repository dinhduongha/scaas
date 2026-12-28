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
    /// ZAP-0020 (2): a withdraw's `leg` neither 1 (`PUBLIC`) nor 2 (`ZETHER`).
    error PoolLeg();
    /// ZAP-0020 (2): a withdraw's recipient zero, `SHIELD_POOL`, `UA_POOL` or the token; its relayer `SHIELD_POOL`,
    /// `UA_POOL` or the token.
    error PoolPayee();
    /// ZAP-0020 (2): a fee without a relayer to receive it.
    error FeeWithoutRelayer();
    /// ZAP-0020 (3), ZAP-0069: the note tree's `2^32` leaves are taken (`PoseidonBls`'s error and selector).
    error TreeFull();
    /// ZAP-0020 (4): `root` is not one of the last 30 note roots (ZAP-0007).
    error UnknownRoot();
    /// ZAP-0020 (4): a non-zero `aspRoot` under `associationMode = ALL`.
    error AspRootForbidden();
    /// ZAP-0020 (4): `aspRoot` in neither the association window (`CHAIN_DERIVED`) nor the ASP's (`NAMED_ASP`).
    error UnknownAspRoot();
    /// ZAP-0020 (5): the nullifier is spent.
    error NullifierSpent();
    /// PFS-0007: no spend has the nullifier 0, so a credit's index word 0 is a shield's and nothing else.
    error NullifierZero();
    /// ZAP-0020 (6): a non-empty delivery under `ragequitMode = LINEAGE`.
    error DeliveryForbidden();
    /// ZAP-0020 (6): an auditor link that is not the all-zero form where the token takes none.
    error AuditorLinkForbidden();
    /// ZAP-0020 (6): the all-zero link where the token's `auditorLink` is on.
    error AuditorLinkRequired();

    /// ZAP-0021: a withdraw landed; `changeIndex` the change leaf's position.
    event PoolWithdrawn(
        bytes32 indexed nullifier,
        uint8 leg,
        bytes32 indexed recipient,
        uint64 amount,
        bytes32 relayer,
        uint64 fee,
        uint32 changeIndex
    );

    /// ZAP-0019 to ZAP-0021 (§5.3): a withdraw of a public `amount` on leg `w.leg` (1 `PUBLIC`: `amount · shieldScale`
    /// public units from `SHIELD_POOL` to `w.recipient`; 2 `ZETHER`: `[amount]G` into the recipient's pending), `w.fee`
    /// to `w.relayer`, the change leaf inserted. Unsigned and sent by anyone: the proof of the spend secret under the
    /// token's withdraw key, over `ctx` (ZAP-0019), is the authority (ruling 5).
    function mtxPoolWithdraw(
        ZetherPoolTypes.ZetherPoolWithdraw calldata w,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link,
        bytes calldata proof
    ) external;
    /// ZAP-0062 (7): the auditor copy `(cWa, dWa)` not as the token's `auditorMode` asks (`FULL` both set, `NONE` both
    /// `O`, `OPTIONAL` both or neither).
    error PoolAuditorCopy();
    /// ZAP-0062 (7): `dW` or `cCpW` is `O`.
    error BadCredit();

    /// ZAP-0063: a hidden-amount withdraw landed; `changeIndex` the change leaf's position.
    event PoolWithdrawnHidden(
        bytes32 indexed nullifier, bytes32 indexed recipient, bytes32 relayer, uint64 fee, uint32 changeIndex
    );

    /// ZAP-0061 to ZAP-0063 (§5.7): a withdraw whose amount `w` stays hidden, paid as the fresh credit `(cW, dW)` into
    /// the pending of `w.recipient` (a registered Zether UA, its key read from the registry) with the auditor copy as
    /// the token's `auditorMode` asks, `w.fee` public to `w.relayer`, the change leaf inserted. Unsigned and sent by
    /// anyone: the proof under the token's hidden-withdraw key, over `ctx` (ZAP-0061), with the credit's Σ and the
    /// opening PoK of `cCpW` is the authority (ruling 5).
    function mtxPoolWithdrawHidden(
        ZetherPoolTypes.ZetherPoolWithdrawHidden calldata w,
        ZetherPoolTypes.ZetherPoolCredit calldata credit,
        ZetherPoolTypes.ZetherPoolCreditSigma calldata sigma,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link,
        bytes calldata proof
    ) external;
    /// ZAP-0022: no deposit record for `label`.
    error LabelUnknown();
    /// ZAP-0022: `leafIndex` not below the note tree's `nextIndex`.
    error LeafUnknown();

    /// ZAP-0023: a ragequit landed; the value returned to the label's depositor by its source.
    event PoolRagequit(bytes32 indexed label, bytes32 indexed depositor, bytes32 indexed nullifier, uint64 amount);

    /// ZAP-0022, ZAP-0023 (§5.4): the note at `leafIndex` of the deposit `label` spent back to the label's recorded
    /// depositor (hidden source: `[amount]G` into its pending; public: `amount · shieldScale` public units from
    /// `SHIELD_POOL`), signed by that depositor over `ZetherPoolRagequit` (the statement and the proof's hash); the proof
    /// may be another party's (the note's owner). Open under `PAUSE`, for a frozen or denied depositor, at a full tree.
    function mtxPoolRagequit(
        bytes32 label,
        uint32 leafIndex,
        uint64 amount,
        bytes32 nullifier,
        uint64 validUntilBlock,
        bytes calldata proof,
        IUARegistry.UASig calldata auth
    ) external;

    /// ZAP-0025: the label is excluded already (an exclusion is permanent).
    error LabelExcluded();
    /// ZAP-0025: `label`'s association leaf set to 0 by a holder of bit 5 `FREEZE`, `ref` its reference.
    event PoolLabelExcluded(bytes32 indexed label, bytes32 ref);

    /// ZAP-0025 (§5.6, `CHAIN_DERIVED`, kinds 10 / 11): `freeze`'s authority (bit 5 through `_holderOnChain` and
    /// `GovernanceUse.use`), then the pool on, `CHAIN_DERIVED`, `ref ≠ 0`, the label known and not excluded, `siblings` its
    /// association leaf's current path; the leaf set to 0, the window restarted (`assocEpoch + 1`). Open under `PAUSE`.
    function poolExclude(bytes32 label, bytes32 ref, bytes32[32] calldata siblings, bytes32 chainUid_) external;
    /// ZAP-0012, ZAP-0066 (`CHAIN_DERIVED`, kinds 10 / 11): the association window (`window` roots pushed since the last
    /// restart, the first at slot 0, slot `k mod 30` the `(k+1)`-th) and `assocEpoch`, the number of restarts.
    function poolAssocRoots() external view returns (bytes32[30] memory roots, uint32 window, uint32 assocEpoch);
    /// ZAP-0012, ZAP-0066: the deposits at positions `from` .. `from + n` (n ≤ 100, else `PageTooLarge`): each label of
    /// `depositLabels` and its record, `excluded` included (a reader's association leaf is 0 there).
    function poolDeposits(uint32 from, uint32 n)
        external
        view
        returns (bytes32[] memory labels, ZetherPoolTypes.ZetherPoolDepositRecord[] memory records);

    /// ZAP-0026: a pool field of another association mode (`mtxPoolSetAspRoot` off `NAMED_ASP`).
    error PoolFieldForMode();
    /// ZAP-0026: `seq` is not `aspSeq + 1`.
    error AspSeq();
    /// ZAP-0026: the ASP posted `root` as its `seq`-th.
    event PoolAspRoot(bytes32 root, uint64 seq);

    /// ZAP-0026 (§5.6, `NAMED_ASP`): the pool's `aspUA` posts `root` as its `seq`-th (`aspSeq + 1`), signed over
    /// `ZetherPoolAspRoot` (purpose `zether-pool`); `0 < root < r`; pushed into the ASP ring of the last 30.
    function mtxPoolSetAspRoot(bytes32 root, uint64 seq, uint64 validUntilBlock, IUARegistry.UASig calldata auth)
        external;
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
    /// ZAP-0008, ZAP-0066: the record of `nf` and its `withdrawMemos` word (all zero when unspent).
    function poolNullifier(bytes32 nf) external view returns (ZetherPoolTypes.ZetherPoolNullifierRecord memory);
    /// ZAP-0013, ZAP-0066: the auditor link record of `nf`: `cA`, `dA`, `cCp` read from state and the auditor key's
    /// epoch it was made under (all zero when none).
    function poolAuditorLink(bytes32 nf) external view returns (ZetherPoolTypes.ZetherPoolAuditorLinkRecord memory);
    /// ZAP-0013, ZAP-0066: the credit record of a hidden withdraw's `nf`: `R_w` read from state (inline or by its
    /// SSTORE2 pointer, as the token's disclosure mode stored it), `keyEpoch` and that epoch's auditor key (all zero when
    /// none).
    function poolCredit(bytes32 nf) external view returns (ZetherPoolTypes.ZetherPoolCreditRecord memory);
    /// ZAP-0066, ZAP-0056: the spends at positions `from` .. `from + n` (n ≤ 100, else `PageTooLarge`), in the order
    /// they landed: each `nf`, its record and memo, the hidden withdraw's credit (`R_w`, `keyEpoch`) and the auditor link
    /// (`cA`, `dA`, `cCp`, `keyEpoch`), all zero where none; and `spendCount`. A page past the end is short or empty.
    function poolSpends(uint32 from, uint32 n)
        external
        view
        returns (ZetherPoolTypes.ZetherPoolSpendRecord[] memory spends, uint64 spendCount);
    /// ZAP-0012, ZAP-0066 (`NAMED_ASP`): the ring of the ASP's last 30 roots (slot `k mod 30` holds the `(k+1)`-th posted)
    /// and `aspSeq`, the number posted (the ASP signs `aspSeq + 1`).
    function poolAspRoots() external view returns (bytes32[30] memory roots, uint64 aspSeq);
}
