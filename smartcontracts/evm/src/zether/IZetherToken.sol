// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MetaTxLib} from "../common/MetaTxLib.sol";
import {ZetherTypes} from "./ZetherTypes.sol";
import {IZetherVerifier, IZetherBurnVerifier} from "./IZetherVerifier.sol";
import {ITransferDisclosure} from "./ITransferDisclosure.sol";
import {IConfidentialToken, IConfidentialWrappedToken} from "../confidential/IConfidentialToken.sol";
import {IUARegistry} from "../ua/IUARegistry.sol";

/// @title The confidential layer of the kinds `NORMAL_ZETHER` and `WRAPPED_ZETHER` (CTR-ZTH-0044, CTR-ZTH-0045): ElGamal
///        `acc`/`pending` balances over the token's public ERC-20 balance.
/// @notice **UNAUDITED.** Byte-exact contract with the prover: `docs/contracts/zether.md`.
///         The token is also an `IERC20MetaTx` on the one meta-transaction base: every proof-carrying entry point is a
///         direct call (statement `ZTX_V1_DIRECT`, binding 0) or an allowlisted self-call of `mtxExecute`,
///         `executeMetaTransaction` or its signed overload (`ZetherLayer`, TS-D14), whose envelope binding the statement
///         carries (`ZTX_V1_RELAYED`, CTR-ZTH-0034, CTR-ZTH-0051, R35). The proof alone authorises (UA-6): no `auth`, no `accHint`. The shared entry points
///         and events are `IConfidentialToken`'s; `mtxWrapShield` and `mtxUnshieldUnwrap` are on `WRAPPED_ZETHER` only
///         (`IZetherWrappedToken`); the prover views are in `ZetherStatements` (CTR-ZTH-0046).
interface IZetherToken is IConfidentialToken {
    /// @notice Pending into `acc`: Zether's one aggregated pending for any `n ≥ 1` (`IConfidentialToken`'s until group 3g,
    ///         when the PQZ rollover took a key version; the selector is unchanged).
    function mtxRollOver(bytes32 ua, uint256 n) external;

    /// @notice A curve point, EIP-2537 encoded: `abi.encode(G1)` is its 128 bytes (BLS12-381 is the only curve, CTR-ZTH-0032).
    struct G1 {
        bytes32 x0;
        bytes32 x1;
        bytes32 y0;
        bytes32 y1;
    }

    /// @notice The explicit parameters of a single-recipient transfer (TS-D17); the statement and the record are the
    ///         ones the packed payload gave (zether.md §10, §11).
    struct ZetherSingle {
        uint64 accSeq;
        uint64 sendCounter;
        uint256 validUntilBlock;
        bytes16 salt;
        bytes32 beneficiaryUA;
        G1 yFrom;
        G1 yTo;
        G1 cOut;
        G1 dOut;
        G1 cDeb;
        G1 cAud;
    }

    struct ZetherLeg {
        G1 yTo;
        G1 cOut;
        G1 cAud;
        G1 dAud;
    }

    /// @notice A multi-recipient transfer; `M` is `legs.length`. On commit-reveal `sealedMemo` is the memo after its clear
    ///         salt (`1 + 40·M` bytes; the memo is `salt ‖ sealedMemo`, CTR-ZTH-0050), else empty.
    struct ZetherMulti {
        uint64 accSeq;
        uint64 sendCounter;
        uint256 validUntilBlock;
        bytes16 salt;
        bytes32 beneficiaryUA;
        uint256 decoyFee;
        G1 yFrom;
        G1 dOut;
        G1 cDeb;
        ZetherLeg[] legs;
        bytes sealedMemo;
    }

    /// @notice An unshield's own parameters; `amount` and the recipient are the entry's.
    struct ZetherBurn {
        uint64 accSeq;
        uint64 sendCounter;
        uint256 validUntilBlock;
        bytes32 beneficiaryUA;
        G1 yFrom;
    }

    /// @notice One account at one block. An unset point is `O`.
    struct AccountState {
        bytes accC;
        bytes accD;
        bytes pendingC;
        bytes pendingD;
        uint64 accSeq;
        uint64 pendingSeq;
        uint64 sendCounter;
        uint64 modeNonce;
        ZetherTypes.RollOverMode mode;
    }

    /// @notice Commit-reveal (HASH): the record `R = salt ‖ B_1 ‖ … ‖ B_M` (also kept in state by SSTORE2, `transferEntry`;
    ///         for off-chain indexers, who see `keccak256(R)` as the commitment).
    event TransferBundles(bytes32 indexed entryRef, bytes bundles);
    event RollOverModeChanged(ZetherTypes.UA indexed account, ZetherTypes.RollOverMode mode);
    /// @notice A holder of bit 32 proposed `newKey` as the auditor of `epoch` (CTR-ZTH-0095); it applies at `eta` on the same
    ///         holder's confirm, within 7 days (at once when the delay is 0).
    event AuditorKeyProposed(uint32 epoch, bytes newKey, bytes32 proposer, uint64 eta);
    /// @notice The auditor key from `epoch` on; `previousKey` stays the key of every earlier entry since its epoch.
    event AuditorKeySet(uint32 epoch, bytes previousKey, bytes newKey);

    error AccountNotRegistered(ZetherTypes.UA account);
    /// @notice PWR-0011: a public creation (`creatorId == pad(factory())`) whose pool resolved to off.
    error PublicWrapNeedsPool();
    /// @notice PWR-0011: a public creation on an env registry with no home for the Zether account kind (`0x0141`).
    error PublicWrapNeedsKeyKind(uint16 kind);
    /// @notice PWR-0010: `publicWrapConfig` of a confidential token of this factory (kinds 2-5, 10-13).
    error UnderlyingConfidential(address underlying);
    /// @notice A multi-recipient `decoyFee` below the token's `minDecoyFee`, or `≥ 2^64` (owner 2026-10-20; as PQZ's).
    error DecoyFeeOutOfRange(uint256 decoyFee, uint256 minDecoyFee);
    error AmountOutOfRange(uint256 amount, uint256 max);
    error ProofRejected();
    error StaleAccSeq(uint256 expected, uint256 got);
    error StaleSendCounter(uint256 expected, uint256 got);
    error SelfTransfer();
    error BadRecipientCount(uint256 count);
    error DuplicateRecipient(ZetherTypes.UA recipient);
    /// @notice A pool deposit's transfer (ZAP-0015 (2)): not exactly one leg; its leg's key not the sink `H_pool`.
    error PoolDepositLegs();
    error PoolSinkKey();
    /// @notice A `sealedMemo` of the wrong length for the stored form (`length`, its length).
    error BadPayload(uint256 length);
    error RollOverOwnerOnly(ZetherTypes.UA account);
    error RollOverExpired(uint256 validUntilBlock);
    error PendingSeqMismatch(uint256 expected, uint256 got);
    error ZeroRecipient();
    /// @notice `OPTIONAL` auditor: every `C_aud_j` is `O` (left out) or none is (CTR-ZTH-0042).
    error AuditorLegsMixed();
    /// @notice `FULL` auditor: a transfer left the auditor out (some `C_aud_j = O`).
    error AuditorRequired();
    /// @notice `NONE` auditor: a transfer carries an auditor leg (some `C_aud_j ≠ O`).
    error AuditorForbidden();
    /// @notice With the auditor on (statement `Y_a` = the token key), the auditor key is the sender (`Y_f`) or a recipient
    ///         (`Y_t`, any `Y_tj`): refused on every transfer form, direct, relayed and in the statement views (review C0-1;
    ///         the Zether twin of PQZ F-4).
    error AuditorKeyAsParty();
    /// @notice A transfer or unshield statement past its `validUntilBlock` (`block.number > validUntilBlock`; header word
    ///         15), the rule of the PQZ header (review C0-9).
    error TransferExpired(uint256 validUntilBlock);
    /// @notice A `COMPACT` token refuses `mtxConfidentialTransferSingle` (CTR-ZTH-0048).
    error TransferEntryDisabled(uint8 disclosureMode);
    /// @notice `ConfidentialConfig.disclosureMode` is neither BUNDLE nor COMPACT (CTR-ZTH-0048).
    error BadDisclosureMode(uint8 mode);
    /// @notice `ConfidentialConfig.auditorMode` unknown, FULL or OPTIONAL without a key, or NONE with one (CTR-ZTH-0049).
    error BadAuditorMode(uint8 mode);
    /// @notice The release's verifier does not run on this chain (`isSupportedOnThisChain()` false or unanswered: a
    ///         BLS12-381 verifier without EIP-2537); `curve` its `curveName()` (plan 5g-Z2, from the factory's gate).
    error VerifierUnsupportedOnThisChain(address verifier, string curve);
    /// @notice A `ConfidentialConfig` the token refuses (CTR-ZTH-0004, CTR-ZTH-0026).
    error BadInit();
    /// @notice `setAuditorKey`: the new key is not one valid point of the curve's encoding, or is `O` (CTR-ZTH-0095).
    error AuditorKeyInvalid();
    /// @notice `setAuditorKey`: the proof of possession of the new key over its `AuditorConsent` digest fails (CTR-ZTH-0095).
    error AuditorConsentInvalid();
    /// @notice `mtxWrapShield`: the public-equivalent of the deposit is not a whole number of shielded units.
    error AmountNotScaled(uint256 minted, uint256 shieldScale);
    /// @notice A point the verifier or a group operation refuses: not on the curve, outside the subgroup, not canonical.
    ///         Every untrusted point reaches the one MSM, so a bad point always reverts with it (zether.md §9.1).
    error BadPoint();
    /// @notice `mtxRollOver` with `n = 0`.
    error RollOverRange(uint256 n);

    // ------------------------------------------------------------------ per-token parameters (immutable)

    /// @notice The total cap in shielded units, `≤ 2^54` (CTR-ZTH-0026).
    function maxDecryptableShielded() external view returns (uint256);
    /// @notice Public units per shielded unit (CTR-ZTH-0004).
    function shieldScale() external view returns (uint256);
    /// @notice The inner fee, `< 2^64` and `< maxDecryptableShielded`; never a function of `v` (CTR-ZTH-0007).
    function confidentialFee() external view returns (uint256);
    /// @notice The least per-leg `decoyFee` of a multi-recipient transfer (owner 2026-10-20); `confidentialFee + 16 ·
    ///         minDecoyFee` is `< 2^64` and `< maxDecryptableShielded`. 0 allowed.
    function minDecoyFee() external view returns (uint256);
    /// @notice The auditor key (`ITransferDisclosure.AUDITOR`), empty exactly when `auditorMode()` is `NONE` (CTR-ZTH-0009).
    function auditorKey() external view returns (bytes memory);
    /// @notice `NONE`, `FULL` (every transfer includes the auditor) or `OPTIONAL` (the sender's choice per transfer).
    function auditorMode() external view returns (ZetherTypes.AuditorMode);
    /// @notice The key of `entryRef`'s auditor (ABS-0008, CTR-ZTH-0095): the list entry's when one was named, else the shared
    ///         auditor's of the recorded epoch. An unknown or opt-out `entryRef` answers epoch 0's; the caller checks the entry.
    function auditorKeyOf(bytes32 entryRef) external view returns (bytes memory);
    /// @notice The current `auditorEpoch` and the stored proposal (set-auditor spec §8): `pending` the proposed key's
    ///         `keccak256` (the key is in `AuditorKeyProposed`); `status` 0 none, 1 waiting (before `eta`), 2 confirmable
    ///         (`[eta, eta + 7 days]`), 3 expired (the slot is free), 4 void (its proposer lost the bit, or bit 32 is off:
    ///         then `pending`, `eta` and `proposer` read 0).
    function auditorState()
        external
        view
        returns (uint32 epoch, bytes32 pending, uint64 eta, bytes32 proposer, uint8 status);
    /// @notice Whether `auditorUA` is on the list now, and whether as the shared auditor (ABS-0012).
    function auditorListed(bytes32 auditorUA) external view returns (bool listed, bool shared);
    /// @notice The list entry of `auditorUA`: enabled (on the list from `eta` on) and the key of its consent.
    function listedAuditor(bytes32 auditorUA) external view returns (bool enabled, uint64 eta, bytes memory key);
    /// @notice `ua`'s auditor now (ABS-0002): `level` 0 the shared one, 1 its group's, 2 its own.
    function auditorOf(bytes32 ua) external view returns (uint8 level, bytes32 auditorUA);
    /// @notice The stored assignments of `ua`: its own auditor and its group, 0 for none.
    function uaAuditorState(bytes32 ua) external view returns (bytes32 auditorUA, uint32 group);
    function groupAuditor(uint32 group) external view returns (bytes32 auditorUA);
    /// @notice The list auditor `entryRef` recorded, 0 for the shared one's or no audited entry (ABS-0008).
    function entryAuditorUA(bytes32 entryRef) external view returns (bytes32 auditorUA);
    /// @notice The rest of the record: `shared` only on a token created with bit 32; `epoch` the shared line's.
    function entryAuditorMeta(bytes32 entryRef) external view returns (bool shared, uint8 auditorCheck, uint32 epoch);
    /// @notice `BUNDLE` (`mtxConfidentialTransfer` stores the record inline; `…Compact` stores it by SSTORE2) or `COMPACT`
    ///         (`mtxConfidentialTransfer` and `…Compact` are commit-reveal; single refused). Both keep `R` in state.
    function disclosureMode() external view returns (ZetherTypes.DisclosureMode);
    /// @notice The canonical `ZetherDisclosure` (stateless, shared), an implementation immutable (CTR-ZTH-0043).
    function disclosure() external view returns (ITransferDisclosure);
    /// @notice The curve's transfer verifier (transfers, the group operations), an implementation immutable that
    ///         `OpenFactory` checks against its canonical set at registration (CTR-ZTH-0020).
    function verifier() external view returns (IZetherVerifier);
    /// @notice The curve's burn verifier (unshield, unshield-unwrap), likewise (CTR-ZTH-0020).
    function burnVerifier() external view returns (IZetherBurnVerifier);
    /// @notice The release's curve, `"bls12-381"` (the transfer verifier's `curveName()`): an attribute of
    ///         the implementation version; version numbers carry no curve meaning.
    function curve() external view returns (string memory);
    // `registry()` (the account registry, an implementation immutable, CTR-ZTH-0044) is `UAMetaTxBase`'s, as in `IUALedger`.

    // ------------------------------------------------------------------ state

    /// @notice Record of `entryRef` for `disclosure()`, always read from state (review C0-3): `R = salt ‖ B_1 ‖ … ‖ B_M`
    ///         (BUNDLE and the single format inline, commit-reveal by SSTORE2), empty for an unknown ref. Multi-recipient
    ///         `B_j = Y_tj ‖ C_out_j ‖ D_out ‖ C_aud_j ‖ D_aud_j` (review C0-1); the single format `B = Y_t ‖ C_out ‖ D_out ‖
    ///         C_aud` (`16 + 4P` bytes).
    function transferEntry(bytes32 entryRef) external view returns (bytes memory R);
    /// @notice The sender memo of a commit-reveal entry (`17 + 40·M` bytes, CTR-ZTH-0050), empty otherwise.
    function transferMemo(bytes32 entryRef) external view returns (bytes memory);
    /// @notice PFS-0001, PFS-0007: the `entryRef` of the transfer, or the nullifier of the pool payout, whose leg was credit number `pendingSeq` of `account`; that leg is the one
    ///         whose key's UA is `account`. 0 for a shield, a wrap-shield and a `pendingSeq` the account has not reached,
    ///         and nothing else. Which of the two it is: `entryOrigin` has a sender, or `poolNullifier` a kind.
    function creditAt(ZetherTypes.UA account, uint64 pendingSeq) external view returns (bytes32 ref);
    /// @notice PFS-0008: the shield or wrap-shield that was credit number `pendingSeq` of `account`: the id whose public balance or
    ///         underlying paid it (a contract that called; the signer, never the relayer), the amount in shielded units and the
    ///         block it landed in (0: not kept, from block 2^40 on). All 0 for every other credit.
    function shieldAt(ZetherTypes.UA account, uint64 pendingSeq)
        external
        view
        returns (bytes32 payer, uint64 amount, uint64 blockNumber);
    /// @notice PFS-0002: the sender of the transfer `entryRef` and its `sendCounter` before that transfer, the two the
    ///         reference is a hash of; both 0 for an unknown one and for a hidden pool deposit, which credits nobody.
    function entryOrigin(bytes32 entryRef) external view returns (bytes32 fromUA, uint64 counter);
    /// @notice Σ of every `acc` and `pending` exponent (shielded units); `totalSupply()` counts public units only.
    function totalShielded() external view returns (uint256);
    function registered(ZetherTypes.UA account) external view returns (bool);
    function accountState(ZetherTypes.UA account) external view returns (AccountState memory);
    function sendCounter(ZetherTypes.UA account) external view returns (uint256);
    /// @notice The binding a relayed proof carries on the merged entries and `mtxExecute` (CTR-ZTH-0051, R35): tag
    ///         `SCAAS-ZETHER-UA-ENVELOPE-V1`, `from` as `bytes32`, every envelope field except `data`, plus `chainUid`.
    ///         `executeMetaTransaction`'s address binding (CTR-ZTH-0006) has no view (legacy/ua-mtx-merge/).
    function envelopeBinding(MetaTxLib.UAMetaTransaction calldata m) external view returns (bytes32);

    // ------------------------------------------------------------------ Zether-only entry points (CTR-ZTH-0045)

    // Each transfer names its auditor (CTR-GOV-0037, ABS-0001): with the auditor copy, `auditorUA` is on the token's list now
    // (`AuditorNotListed`) and the copy is under that auditor's key; `auditorCheck` (ABS-0015) 0 asks nothing more, 1 that it is
    // the sender's auditor now, 2 that it is every recipient's (`AuditorNotAssigned`). Without the copy both are 0
    // (`AuditorForbidden`). The proof binds the auditor through its key `Y_a`. A direct call's proof binds the flag too, in the
    // binding word; a relayed payment's flag is bound by the envelope's signature alone, not by the statement.

    /// @notice Multi-recipient, in the token's default storage mode.
    function mtxConfidentialTransfer(
        ZetherMulti calldata t,
        bytes32 auditorUA,
        uint8 auditorCheck,
        bytes calldata proof
    ) external returns (bytes32 entryRef);
    /// @notice Multi-recipient, commit-reveal on every token.
    function mtxConfidentialTransferCompact(
        ZetherMulti calldata t,
        bytes32 auditorUA,
        uint8 auditorCheck,
        bytes calldata proof
    ) external returns (bytes32 entryRef);
    /// @notice Single-recipient, in the token's default storage mode.
    function mtxConfidentialTransferSingle(
        ZetherSingle calldata t,
        bytes32 auditorUA,
        uint8 auditorCheck,
        bytes calldata proof
    ) external returns (bytes32 entryRef);
    /// @notice `amount` shielded units out as `amount · shieldScale` public units from `SHIELD_POOL` to `recipient`: a
    ///         native address as its zero-padded id, or a registered SIGNING UA (credited on the UA ledger); the pools
    ///         are refused.
    function mtxUnshield(ZetherBurn calldata b, uint256 amount, bytes32 recipient, bytes calldata proof) external;
    /// @notice Skips `OWNER_ONLY` items.
    function mtxRollOverBatch(ZetherTypes.UA[] calldata accounts) external;
    /// @notice Owner roll-over: a registered Zether UA only (`AccountNotRegistered` otherwise). `ownerSig` is the typed
    ///         `ZetherRollOver` under `zether-owner` (TS-D19), its Schnorr in `signature`.
    function mtxRollOverSigned(
        ZetherTypes.UA account,
        uint64 expectedPendingSeq,
        uint64 validUntilBlock,
        IUARegistry.UASig calldata ownerSig
    ) external;
    /// @notice Bit 32 `AUDITOR` (CTR-ZTH-0095, CTR-GOV-0031): a holder proposes `newKey` as the auditor of `epoch`
    ///         (`auditorEpoch + 1`), then confirms it with the same call after `max(factory noticePeriod, grantDelay)` and
    ///         within 7 days; the current key as `newKey` cancels the holder's own proposal. `pop` is the Schnorr proof of
    ///         possession of the new key, `R ‖ be32(z)`, over the typed `AuditorConsent(address token,bytes32 auditor,uint32
    ///         epoch,bytes32 chainUid)` of this token (`auditor` = the key's UA), checked at the proposal and at the apply.
    function setAuditorKey(bytes calldata newKey, uint32 epoch, bytes calldata pop, bytes32 chainUid_) external;
    /// @notice Bit 32: `key`'s auditor (`toUA(key)`) joins the token's auditor list after the same delay (ABS-0003), or a disabled
    ///         one comes back with a new consent. `pop` as `setAuditorKey`'s, over the typed `AuditorListConsent(address
    ///         token,bytes32 auditor,uint64 keyVersion,bytes32 chainUid)` with `keyVersion` 0. `AuditorAlreadyListed` while
    ///         enabled or waiting.
    function enrolAuditorKey(bytes calldata key, bytes calldata pop, bytes32 chainUid_) external;
    /// @notice Bit 32: a disabled entry back on the list after the delay, without a new consent.
    function enableAuditor(bytes32 auditorUA, bytes32 chainUid_) external;
    /// @notice Bit 32: an enabled or waiting entry off the list at once. The shared auditor stays on it without an entry.
    function disableAuditor(bytes32 auditorUA, bytes32 chainUid_) external;
    /// @notice Bit 32 (ABS-0004): `ua`'s own auditor, an entry enabled now; 0 for none.
    function setUaAuditor(bytes32 ua, bytes32 auditorUA, bytes32 chainUid_) external;
    /// @notice Bit 32: the group of `ua`, 0 for none.
    function setUaAuditorGroup(bytes32 ua, uint32 group, bytes32 chainUid_) external;
    /// @notice Bit 32: the auditor of `group` (1 or more), an entry enabled now; 0 for none.
    function setGroupAuditor(uint32 group, bytes32 auditorUA, bytes32 chainUid_) external;
    /// @notice Owner mode change: a registered Zether UA only (`AccountNotRegistered` otherwise); the typed
    ///         `ZetherSetRollOverMode`, as `mtxRollOverSigned`.
    function mtxSetRollOverMode(
        ZetherTypes.UA account,
        ZetherTypes.RollOverMode mode,
        uint64 validUntilBlock,
        IUARegistry.UASig calldata ownerSig
    ) external;
}

/// @title `mtxUnshieldUnwrap` of `WRAPPED_ZETHER`, its explicit form (typed-signing Appendix X.3).
interface IZetherWrappedToken is IConfidentialWrappedToken {
    /// @notice `mtxUnshield`'s debit of `x.amount`, then leg `x.underlying` pays `⌊amount·shieldScale·den/num⌋ ≥ minOut`
    ///         to `x.recipient`: a native address, or a derived UA in the leg's own UA ledger (`transferToUA`;
    ///         `UALegNotLedger` otherwise).
    function mtxUnshieldUnwrap(IZetherToken.ZetherBurn calldata b, Unwrap calldata x, bytes calldata proof) external;
}
