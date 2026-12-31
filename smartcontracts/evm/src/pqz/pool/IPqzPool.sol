// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IFactoryToken} from "../../factory/IFactoryToken.sol";
import {IUARegistry} from "../../ua/IUARegistry.sol";
import {IPqzToken} from "../IPqzToken.sol";
import {
    PqzPoolAspRoot,
    PqzPoolDigest,
    PqzPoolDelivery,
    PqzPoolDeliveryRecord,
    PqzPoolDepositRecord,
    PqzPoolLink,
    PqzPoolLinkOpen,
    PqzPoolLinkRecord,
    PqzPoolNullifierRecord,
    PqzPoolNoteIn,
    PqzPoolOutput,
    PqzPoolPublicDeposit,
    PqzPoolRagequit,
    PqzPoolSpendRecord,
    PqzPoolStepARecord,
    PqzPoolWithdraw,
    PqzPoolWithdrawHidden,
    PqzPoolWithdrawStepA,
    PqzPoolWithdrawStepB
} from "./PqzPoolTypes.sol";

/// @title The PQZ pool's views and errors on the four PQZ kinds (PQP-0001, PQP-0002, PQP-0042). **UNAUDITED.**
interface IPqzPool {
    /// @notice `CUSTOM` on a `PRECOMPILE` token whose precompile answers op 15 with a word other than `POOL_SELFTEST`.
    error PoolUnsupportedOnThisChain();

    /// @notice PQP-0005: a pool token's env names no sink key pointer, or one whose data is not the expansion of this
    ///         chain's and set's seed.
    error PoolSinkKeyMismatch();

    /// @notice §6's first common check: the token has no pool (`poolOn()` false).
    error PoolDisabled();

    /// @notice §6's second common check: the struct's `token` is not this token.
    error PoolTokenMismatch();

    /// @notice §6's fourth common check: `block.number > validUntilBlock`. (The third is `IAdmin.ChainUidMismatch`.)
    error PoolExpired();

    /// @notice PQP-0020: step 1's `t.toUA` is not `POOL_SINK`.
    error PoolSinkRequired();

    /// @notice PQP-0005: an entry other than step 1 names `POOL_SINK` as a receiver or a fee recipient.
    error PoolSinkReserved();

    /// @notice PQP-0007: no free leaf slot, `nextIndex + reservedLeaves = 2^32` (the selector of `PqzPoolTree.TreeFull`).
    error TreeFull();

    /// @notice PQP-0009: `depositCount` is `2^32`.
    error PoolDepositsFull();

    /// @notice PQP-0081: a delivery neither all empty nor `kemScheme` 1 with the three lengths.
    error DeliveryMalformed();

    /// @notice PQP-0070: a depositor of kinds 12 / 13 the token's rules refuse.
    error PoolNotAdmitted(bytes32 ua);

    /// @notice PQP-0020: step 1 landed; deposit `n` waits in the sink for its step 2.
    event PoolDepositPending(uint64 indexed n, bytes32 indexed depositor, bytes32 entryRef);

    /// @notice PQP-0021: no hidden deposit `depositNo` (no record, or a public one: `source ≠ 1`).
    error PoolCreditUnknown(uint64 depositNo);

    /// @notice PQP-0021: deposit `depositNo`'s sink credit was consumed by its step 2.
    error PoolCreditConsumed(uint64 depositNo);

    /// @notice PQP-0021, PQP-0024: deposit `depositNo`'s leaf is the note tree's leaf `leafIndex` (step 2, the public deposit).
    event PoolDeposited(uint64 indexed depositNo, uint32 leafIndex, PqzPoolDigest leaf);

    /// @notice PQP-0024: denominations off, or `denomination` not in the list.
    error PoolDenomination(uint64 denomination);

    /// @notice PQP-0024: `passed > 1`, or `passed = 1` under `LINEAGE`.
    error PoolFieldForMode();

    /// @notice PQP-0009, PQP-0081: delivery record `index` appended (`leafIndex` `2^32 − 1` for a hidden deposit's).
    event PoolDelivery(uint64 indexed index, uint32 leafIndex);

    /// @notice PQP-0026: `relayer ≠ 0` and the sender is another address.
    error PoolNotRelayer();

    /// @notice §6's fee rules: a committed fee above `maxFee` (`maxFee ≠ 0`).
    error PoolFeeTooHigh();

    /// @notice §6's fee rules: a positive fee with fee recipient zero.
    error PoolFeeRecipient();

    /// @notice PQP-0026: `amount + fee + feeL ≥ 2^64`.
    error PoolAmountRange();

    /// @notice PQP-0026: `root` is none of the note tree's last 30 roots (PQP-0007).
    error UnknownRoot();

    /// @notice PQP-0026: `aspRoot` is not in the association window of the current epoch.
    error UnknownAspRoot();

    /// @notice PQP-0009: the nullifier has a record.
    error NullifierSpent();

    /// @notice PQP-0026: nullifier `nf` spent by a public withdraw; its change is leaf `changeIndex`; `amount` to `recipient`,
    ///         `fee` to the fee recipient.
    event PoolWithdrawn(PqzPoolDigest nf, uint32 changeIndex, bytes32 recipient, uint64 amount, uint64 fee);

    /// @notice PQP-0027, PQP-0028: the hidden withdraw's form is not this entry's (`form` the token's `poolWithdrawForm()`).
    error PoolWithdrawForm(uint8 form);

    /// @notice PQP-0027: nullifier `nf` spent by a merged hidden withdraw; its change is leaf `changeIndex`; the payout a PQZ
    ///         credit of `recipient` (op 1's `Credited`), `fee` to the fee recipient.
    event PoolWithdrawHidden(PqzPoolDigest nf, uint32 changeIndex, bytes32 recipient, uint64 fee);

    /// @notice PQP-0028: step B names a nullifier without a step-A record.
    error PoolStepAUnknown();

    /// @notice PQP-0028: the step-A record was consumed by an earlier step B.
    error PoolStepAConsumed();

    /// @notice PQP-0028, PQP-0029 (ruling 16): on kinds 12 / 13 a deferred payout's recipient `ua` (step B's, the link's) is
    ///         refused by the receiver check and not frozen; nothing is consumed.
    error PoolRecipientRefused(bytes32 ua);

    /// @notice PQP-0028: step A spent nullifier `nf`; its change is leaf `changeIndex`; the payout to `recipient` waits for step
    ///         B (the step-A record); `fee` to the fee recipient, `feeB` kept in `SHIELD_POOL` for step B's sender.
    event PoolStepA(PqzPoolDigest nf, uint32 changeIndex, bytes32 recipient, uint64 fee, uint64 feeB);

    /// @notice PQP-0028: step B of nullifier `nf` landed: the payout a PQZ credit of `recipient`, `feeB` to its fee recipient.
    event PoolStepB(PqzPoolDigest nf, bytes32 recipient, uint64 feeB);

    /// @notice PQP-0029: `mtxPoolLink` names a nullifier without a link record.
    error PoolLinkUnknown();

    /// @notice PQP-0029: the link of this nullifier has landed.
    error PoolLinkDone();

    /// @notice PQP-0028, PQP-0036: with the link, step B waits until the link of its nullifier has landed.
    error PoolLinkPending();

    /// @notice PQP-0029: the link of nullifier `nf` landed: its ciphertext in state, the withdraw's payouts released.
    event PoolLinked(PqzPoolDigest nf);

    /// @notice §6 (kinds 12 / 13, a deferred fee): the fee-recipient hook refused `from` by a decision, so `amount` of the
    ///         withdraw of nullifier `nf` went to the payout's recipient `to` (nothing burned).
    event PoolFeeRedirected(PqzPoolDigest nf, bytes32 from, bytes32 to, uint64 amount);

    /// @notice PQP-0030: `payout` not 1 or 2, or its fields not the payout's (payout 1: `amount > 0`, `out` empty; payout 2:
    ///         `amount = 0`).
    error PoolPayoutKind();

    /// @notice PQP-0030: the deposit record's depositor is not `r.depositor`.
    error PoolNotDepositor();

    /// @notice PQP-0030: `leafIndex` is not below the note tree's `nextIndex`.
    error PoolLeafUnknown();

    /// @notice PQP-0030: the note of nullifier `nf` at leaf `leafIndex` (deposit `depositNo`'s label) ragequit to its depositor.
    event PoolRagequit(PqzPoolDigest nf, uint64 depositNo, uint32 leafIndex);

    /// @notice PQP-0037: the record is already excluded (an exclusion is permanent; no re-admission entry).
    error PoolAlreadyExcluded();

    /// @notice PQP-0037: `path` is not the form `poolAssocStep()` takes (32 siblings where 1, empty where 2), or where 1 it
    ///         does not reproduce the stored association root.
    error PoolPathMismatch();

    /// @notice PQP-0037: deposit `depositNo` excluded from the association tree, `ref` the issuer's reference.
    event PoolExcluded(uint64 indexed depositNo, bytes32 ref);

    /// @notice PQP-0038: `root` posted by the ASP into the ring of 30 (`NAMED_ASP`), `seq` the new `aspSeq`.
    event PoolAspRoot(PqzPoolDigest root, uint64 seq);

    /// @notice PQP-0020: hidden deposit, step 1: op 1 to `POOL_SINK` (`t.toUA`), its `memoHash` word folded with the note's
    ///         hiding commitment and the delivery; returns the transfer's `entryRef`. The signed twin (a `UAEnvelope` first, its
    ///         `auth` over `UAPqzPoolDepositHidden`) is declared on the face only.
    function mtxPoolDepositHidden(
        IPqzToken.PqzTransferArgs calldata t,
        PqzPoolDigest calldata commitment,
        PqzPoolDelivery calldata delivery,
        bytes calldata proof,
        IUARegistry.UASig calldata pqzAuth,
        bytes calldata accHint,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) external returns (bytes32);

    /// @notice PQP-0061: step 1's statement (op 1's, to the sink, the folded word) after every cheap check; `binding` as
    ///         `transferSingleStatement`'s (0 a direct call, else the relayed call's envelope binding).
    function poolDepositHiddenStatement(
        IPqzToken.PqzTransferArgs calldata t,
        PqzPoolDigest calldata commitment,
        PqzPoolDelivery calldata delivery,
        bytes32 binding
    ) external view returns (bytes memory);

    /// @notice PQP-0021: hidden deposit, step 2, unsigned (anyone may send it): `R_NOTE_IN` (op 8) over the statement the token
    ///         builds from state (`π`, the label of `depositNo`, the record's commitment, `pk_pool`, the sink credit's `u`,
    ///         `v_t`), only `n.leaf` from calldata; the leaf into the slot step 1 reserved.
    function mtxPoolDepositComplete(
        PqzPoolNoteIn calldata n,
        bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) external;

    /// @notice PQP-0061: step 2's statement (`ctx` the struct's `hashStruct`); a view does not repeat the entry's state checks.
    function poolNoteInStatement(PqzPoolNoteIn calldata n) external view returns (bytes memory);

    /// @notice PQP-0024: the public deposit, no proof, signed by the depositor (`poolAuth` over `PqzPoolPublicDeposit`, purpose
    ///         `pqz-pool`, its `(batch, nonce)` the UA ledger's): `denomination · shieldScale` public units into `SHIELD_POOL`, the
    ///         leaf `H_1(d_lo, d_hi, passed, label, precommitment)` inserted, the record (`source = 2`, `status = 2`), the
    ///         delivery record if one is given.
    function mtxPoolDepositPublic(PqzPoolPublicDeposit calldata d, IUARegistry.UASig calldata poolAuth) external;

    /// @notice PQP-0026: the public withdraw, unsigned (`ctx` binds every field; `relayer ≠ 0` names its one sender): op 9
    ///         (`WITHDRAW`) over the statement the token builds, the nullifier record, the change leaf inserted, `amount` to
    ///         `recipient` and `fee` to `feeRecipient` out of `SHIELD_POOL`.
    function mtxPoolWithdraw(
        PqzPoolWithdraw calldata w,
        bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) external;

    /// @notice PQP-0061: the public withdraw's statement (core §7.3; `ctx` the struct's `hashStruct`); a view does not repeat
    ///         the entry's state checks.
    function poolWithdrawStatement(PqzPoolWithdraw calldata w) external view returns (bytes memory);

    /// @notice PQP-0027: the merged hidden withdraw (`poolWithdrawForm() = 1`, else `PoolWithdrawForm(2)`), unsigned: op 10
    ///         (`WITHDRAW-HIDDEN`) over the statement the token builds (`out` decoded from the stored form), the payout a PQZ
    ///         credit of `w.recipient` in op 1's blob layout (its fields written as received), the change leaf inserted, `fee` out
    ///         of `SHIELD_POOL`.
    function mtxPoolWithdrawHidden(
        PqzPoolWithdrawHidden calldata w,
        PqzPoolOutput calldata out,
        bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) external;

    /// @notice PQP-0061: the merged hidden withdraw's statement (core §7.4), `out` through the entry's decoder (`BadPayload`,
    ///         `PoolNotCanonical`); a view does not repeat the entry's other checks.
    function poolWithdrawHiddenStatement(PqzPoolWithdrawHidden calldata w, PqzPoolOutput calldata out)
        external
        view
        returns (bytes memory);

    /// @notice PQP-0028: step A of the two-step hidden withdraw (`poolWithdrawForm() = 2`, else `PoolWithdrawForm(1)`),
    ///         unsigned: op 9 (`WITHDRAW-COMMIT`) over the statement the token builds, the nullifier spent, the change leaf
    ///         inserted, the step-A record (`cw`, `recipient`, `wMemo`, `feeB`, the auditor epoch), `fee` out of `SHIELD_POOL`.
    function mtxPoolWithdrawStepA(
        PqzPoolWithdrawStepA calldata w,
        bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) external;

    /// @notice PQP-0061: step A's statement (core §7.3, `WITHDRAW-COMMIT`); a view does not repeat the entry's state checks.
    function poolStepAStatement(PqzPoolWithdrawStepA calldata w) external view returns (bytes memory);

    /// @notice PQP-0028: step B, unsigned, anyone may send it: op 11 (`NOTE-OUT`) over the statement from the step-A record
    ///         and `b` (`out` decoded from the stored form), the payout a PQZ credit of the record's recipient in op 1's blob
    ///         layout, the record consumed, `feeB` out of `SHIELD_POOL`. Open under `PAUSE`.
    function mtxPoolWithdrawStepB(
        PqzPoolWithdrawStepB calldata b,
        PqzPoolOutput calldata out,
        bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) external;

    /// @notice PQP-0061: step B's statement (core §7.5, `NOTE-OUT`), `out` through the entry's decoder; a view does not
    ///         repeat the entry's other checks (it answers for a consumed or unknown record too).
    function poolStepBStatement(PqzPoolWithdrawStepB calldata b, PqzPoolOutput calldata out)
        external
        view
        returns (bytes memory);

    /// @notice PQP-0029: the link, unsigned, anyone may send it (`relayer ≠ 0` names its one sender): op 14 (`LINK`) over the
    ///         statement from the link record and `l` (`link` decoded from the stored form, `linkHash` its hash), the
    ///         ciphertext in state by SSTORE2 as received, then the payouts the withdraw held: a public withdraw's `amount`,
    ///         its `fee`, step A's `fee`, and `feeL`, out of `SHIELD_POOL`. Open under `PAUSE`.
    function mtxPoolLink(
        PqzPoolLinkOpen calldata l,
        PqzPoolLink calldata link,
        bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) external;

    /// @notice PQP-0061: the link's statement (core §7.8, `LINK`), `link` through the entry's decoder; a view does not repeat
    ///         the entry's other checks (it answers for a landed or unknown record too).
    function poolLinkStatement(PqzPoolLinkOpen calldata l, PqzPoolLink calldata link)
        external
        view
        returns (bytes memory);

    /// @notice PQP-0030: the ragequit, unsigned in its call, executed only with the depositor's `poolAuth` over
    ///         `PqzPoolRagequitAuth(r, proofHash)`, the proof's hash (an `OFFCHAIN` `HASH` token's empty `proof`: the
    ///         verdict's): op 12 (`RAGEQUIT-PUB` / `RAGEQUIT-HID`) over the statement with the
    ///         stored leaf, then the note's value to the depositor's own account (payout 1: public units out of `SHIELD_POOL`;
    ///         payout 2: a PQZ credit from `out`). No association check; open under `PAUSE` and `FREEZE`.
    function mtxPoolRagequit(
        PqzPoolRagequit calldata r,
        PqzPoolOutput calldata out,
        bytes calldata proof,
        IUARegistry.UASig calldata poolAuth,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) external;

    /// @notice PQP-0061: the ragequit's statement (core §7.6), `out` through the entry's decoder on payout 2; a view does not
    ///         repeat the entry's other checks (no `poolAuth`, a spent nullifier answers too).
    function poolRagequitStatement(PqzPoolRagequit calldata r, PqzPoolOutput calldata out)
        external
        view
        returns (bytes memory);

    /// @notice PQP-0037 (`CHAIN_DERIVED`; the faces of kinds 12 / 13 only): `freeze`'s pair (bit 5 on this chain's word, one
    ///         use), then the exclusion of deposit `depositNo` from the association tree: `path` the 32 siblings of its leaf
    ///         where `poolAssocStep() = 1`, empty where 2. Relayed for a holder that is no native account only by the
    ///         `GovernanceRouter`'s `mtxPqzPoolExclude` (PQP-0110). Checks neither `PAUSE` nor `FREEZE`'s state.
    function poolExclude(uint64 depositNo, bytes32 ref, PqzPoolDigest[] calldata path, bytes32 chainUid_) external;

    /// @notice PQP-0038 (`NAMED_ASP`): `a.root` into the ring of the last 30 ASP roots, signed by the pool's `aspUA` (`auth`
    ///         under `PURPOSE_PQZ_POOL` over `PqzPoolAspRoot`), `(batch, nonce)` from the UA ledger's nonce map; a direct call
    ///         by anyone, no envelope. No leaf list is stored (the ASP publishes it off chain). Open under `PAUSE`.
    function mtxPoolPostAspRoot(PqzPoolAspRoot calldata a, IUARegistry.UASig calldata auth) external;

    /// @notice The resolved answer of PQP-0002, fixed at `initialize` for the token's life.
    function poolOn() external view returns (bool);

    /// @notice The pool field as created (`DEFAULT`'s all-zero fields are its defaults).
    function poolConfig() external view returns (IFactoryToken.PqzPoolConfig memory);

    /// @notice The pool constant `π` (PQP-0006), fixed at `initialize`; zero without a pool.
    function poolConstant() external view returns (uint256[6] memory);

    /// @notice PQP-0005: the sink id `POOL_SINK`, the sink key's pointer (0 without a pool) and the key's public seed of this
    ///         chain and set.
    function poolSink() external view returns (bytes32 sink, address pointer, bytes32 seed);

    /// @notice The pool's proof-system id: the set's pool id of `hashMatrix` (PQP-0003, PQP-0051); 0 without a pool.
    function poolPsid() external view returns (bytes32);

    /// @notice The hidden withdraw's form (PQP-0003): 1 merged, 2 two-step; 0 without a pool.
    function poolWithdrawForm() external view returns (uint8);

    /// @notice Where the association leaf is inserted under `CHAIN_DERIVED` (PQP-0003): 1 step 1, 2 step 2; 0 otherwise.
    function poolAssocStep() external view returns (uint8);

    // PQP-0042's views of PQP-0009's records and the ordered pages (Task 21). A page takes `count ≤ 100`, else
    // `IOpenFactory.PageTooLarge(count)`, never clamped; a `from` at or past the end answers an empty page, a page crossing
    // the end the records that exist. No entry resends a delivery (PQP-0039).

    /// @notice The note tree's ring of the last 30 roots (PQP-0007) and the number pushed; only the first
    ///         `min(rootCount, 30)` slots are live.
    function poolRoots() external view returns (PqzPoolDigest[30] memory roots, uint64 rootCount);

    /// @notice The note tree's leaves `from` .. `from + count`.
    function poolLeaves(uint64 from, uint64 count) external view returns (PqzPoolDigest[] memory);

    /// @notice The note tree's next index.
    function poolNextIndex() external view returns (uint64);

    /// @notice The sink credits not yet consumed (leaf slots reserved by step 1).
    function poolReservedLeaves() external view returns (uint64);

    /// @notice The nullifier record of `nf` (all zero while unspent).
    function poolNullifier(PqzPoolDigest calldata nf) external view returns (PqzPoolNullifierRecord memory);

    /// @notice The step-A record of `nf` (the two-step form).
    function poolStepA(PqzPoolDigest calldata nf) external view returns (PqzPoolStepARecord memory);

    /// @notice The auditor link record of `nf`.
    function poolLink(PqzPoolDigest calldata nf) external view returns (PqzPoolLinkRecord memory);

    /// @notice The deposit record of deposit `n`.
    function poolDeposit(uint64 n) external view returns (PqzPoolDepositRecord memory);

    /// @notice `depositCount`.
    function poolDepositCount() external view returns (uint64);

    /// @notice The number of deposits of `ua`.
    function poolDepositCount(bytes32 ua) external view returns (uint64);

    /// @notice The deposit number of `ua`'s `i`-th deposit.
    function poolDepositAt(bytes32 ua, uint64 i) external view returns (uint64);

    /// @notice The delivery records `from` .. `from + count` by index (PQP-0009's order), each with its bytes as stored.
    function poolDeliveries(uint64 from, uint64 count) external view returns (PqzPoolDeliveryRecord[] memory);

    /// @notice `deliveryCount`: the number of delivery records appended.
    function poolDeliveryCount() external view returns (uint64);

    /// @notice The association tree's ring of the last 30 roots (`CHAIN_DERIVED`), the number pushed since the window's last
    ///         restart and `assocEpoch`. Only the first `min(rootCount, 30)` slots are live: an exclusion restarts the ring at
    ///         `rootCount` 1, and the slots past it keep the earlier window's roots, which the token refuses (PQP-0042).
    function poolAssocRoots()
        external
        view
        returns (PqzPoolDigest[30] memory roots, uint64 rootCount, uint64 assocEpoch);

    /// @notice The ring of the ASP's last 30 roots (`NAMED_ASP`) and `aspSeq`.
    function poolAspRoots() external view returns (PqzPoolDigest[30] memory roots, uint64 aspSeq);

    /// @notice The deposit records at positions (`depositNo`) `from` .. `from + count`.
    function poolDeposits(uint64 from, uint64 count) external view returns (PqzPoolDepositRecord[] memory);

    /// @notice The completion log at positions `from` .. `from + count` and `completionCount`.
    function poolCompletions(uint64 from, uint64 count)
        external
        view
        returns (uint64[] memory depositNos, uint64 completionCount);

    /// @notice The spend log at positions `from` .. `from + count` (per position its full key, its event and the records
    ///         under the key) and `spendCount`.
    function poolSpends(uint64 from, uint64 count)
        external
        view
        returns (PqzPoolSpendRecord[] memory spends, uint64 spendCount);
}
