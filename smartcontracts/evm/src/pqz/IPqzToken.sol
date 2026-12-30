// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IConfidentialToken, IConfidentialWrappedToken} from "../confidential/IConfidentialToken.sol";
import {IUARegistry} from "../ua/IUARegistry.sol";

/// @notice Group 3f (PQZ verifier mode spec §4.3): the owner revoked a transferable verifier at once (`previous` the old
///         one, `pqzVerifierEpoch` the new epoch). At file level because the error of the same name, every proof-carrying
///         op's refusal after it, is `IPqzToken`'s (one name for both, spec §4.3).
event PqzVerifierRevoked(bytes32 previous, uint32 pqzVerifierEpoch);

/// @title Events, errors, the account view and the PQZ-only entry points of the PQZ layer (pq-zero-knowledge.md §7.1,
///        §7.8, §9.4); the shared entry points and events are `IConfidentialToken`'s (plan 5h D20).
/// @notice **UNAUDITED.** `bytes32` ids are signing UAs holding a PQZ key (UA-6 U7). The debits take explicit parameters
///         (TS-D17); `pqzAuth` is the holder's own signature over the typed `PqzAuth` of the statement (TS-D19), and the
///         signed overloads (`UAEnvelope`, `UASig`; R36) are `PqzLayer`'s (TS-D14, TS-D16).
interface IPqzToken is IConfidentialToken {
    /// @notice The explicit parameters of op 1 (Appendix X.2): each `u`, `v` a ciphertext part of `PK` or `V` bytes in
    ///         64-bit lanes. `vAuditor` empty: auditor off. `sealedMemo` the memo after its clear salt, 41 bytes on
    ///         commit-reveal (the memo is `salt ‖ sealedMemo`), else empty. `ownTag` (group 3h, pqz-proof-path spec §3,
    ///         PP-3): the holder's tag of its own `(u, v_f)`, computed by its client, stored in the op blob's tail and bound
    ///         by `memoHash = keccak256(memo ‖ ownTag)`; the contract checks no value. On an opening token (`pqzOpening`,
    ///         CTR-PQZ-0037 .. -0040): `uFrom` the sender's own `u_f` (`PK` bytes, its own randomness group), `openingTo` the
    ///         sealed opening to `toUA`, `openingAuditor` to the auditor when `vAuditor` is set, and `memoHash =
    ///         keccak256(memo ‖ ownTag ‖ keccak256(O_t ‖ [O_a]))`; elsewhere all three empty (`BadPayload`).
    struct PqzTransferArgs {
        uint64 p;
        uint256 validUntilBlock;
        uint256 shieldIn;
        bytes32 fromUA;
        uint64 keyVersion; // group 3g (KV-8): the debited key version of `fromUA`
        bytes32 toUA;
        bytes32 beneficiaryUA;
        bytes16 salt;
        bytes32 ownTag;
        bytes u;
        bytes vTo;
        bytes vFrom;
        bytes vAuditor;
        bytes uFrom;
        bytes sealedMemo;
        PqzOpening openingTo;
        PqzOpening openingAuditor;
    }

    /// @notice A sealed opening (CTR-PQZ-0040): the hybrid KEM ciphertext to the reader's opening KEM key (`mlkemCt` 1,568 B,
    ///         `x25519Eph`) and `sealedSeed` (48 B), the leg seed under AES-256-GCM. Stored as `mlkemCt ‖ x25519Eph ‖
    ///         sealedSeed` (1,648 B) in the op blob; the contract checks lengths only. Empty: every field empty or 0.
    struct PqzOpening {
        bytes mlkemCt;
        bytes32 x25519Eph;
        bytes sealedSeed;
    }

    /// @notice An op 7 leg: its UA with its parts. `vAuditor` empty on every leg (auditor off) or on none.
    struct PqzLeg {
        bytes32 ua;
        bytes v;
        bytes vAuditor;
    }

    /// @notice Op 7; `M` is `legs.length`. `u`: `G` randomness groups, `⌈M / S_AUD⌉` with the auditor, `⌈M / 4⌉` without.
    ///         `sealedMemo` `2 + 40·M` bytes on commit-reveal, else empty.
    struct PqzMultiArgs {
        uint64 p;
        uint256 validUntilBlock;
        uint256 shieldIn;
        bytes32 fromUA;
        uint64 keyVersion;
        bytes32 beneficiaryUA;
        uint256 decoyFee;
        bytes16 salt;
        bytes32 ownTag; // group 3h (PP-3), as `PqzTransferArgs.ownTag`
        bytes[] u;
        PqzLeg[] legs;
        bytes vFrom;
        bytes sealedMemo;
    }

    /// @notice A burn, refresh or unshield-unwrap: the amount and the recipient are the entry's. `ownTag` (group 3h, PP-3):
    ///         as `PqzTransferArgs.ownTag`, over `(u', v_f)`.
    struct PqzBurnArgs {
        uint64 p;
        uint256 validUntilBlock;
        uint256 shieldIn;
        bytes32 fromUA;
        uint64 keyVersion;
        bytes32 beneficiaryUA;
        bytes32 ownTag;
        bytes u;
        bytes vFrom;
    }

    /// @notice Group 3f (PQZ verifier mode spec §5.1, AV-5): what the token's verifier UA signs, typed EIP-712 in the token's
    ///         own domain under `PURPOSE_PQZ_VERDICT`: the statement the token built (`statementHash = keccak256` of the
    ///         bytes its statement views return) and the exact proof (`proofHash = keccak256(proof)`), the token, the chain,
    ///         the release's `proofSystemId`, the verifier epoch (a signature dies at every verifier change, A -> B -> A
    ///         included) and `validUntil` (unix seconds, the verifier's own life). Empty (every field 0, an empty `UASig`)
    ///         on a `PRECOMPILE` token, which never reads it.
    struct PqzVerdict {
        address token;
        uint256 chainId;
        bytes32 proofSystemId;
        bytes32 statementHash;
        bytes32 proofHash;
        uint32 pqzVerifierEpoch;
        uint64 validUntil;
    }

    /// @notice The verdict and the verifier's signature over it, last on every proof-carrying entry and the verdict form of
    ///         `verifyTransferAmount` (spec §5.3: one named struct, the legacy code generator's stack; still explicit).
    struct PqzSignedVerdict {
        PqzVerdict pqzVerdict;
        IUARegistry.UASig sig;
    }

    /// @notice `pqzVerifyConfig()` (spec §4.4), for wallets and the node: the mode, the verifier (0: revoked, or a
    ///         `PRECOMPILE` token), fixed or transferable, the epoch, a pending transfer and its `eta`, the notice period
    ///         stored at init (the factory's `noticePeriod()`). Round 3t (CTR-PQZ-0036): the verifier fee, its immutable cap,
    ///         a live pending increase and its `eta` (a dead one reads 0, 0; `PRECOMPILE` 0 for the four).
    struct PqzVerifyConfig {
        uint8 pqzVerifyMode;
        bytes32 verifier;
        bool fixed_;
        uint32 pqzVerifierEpoch;
        bytes32 pending;
        uint64 eta;
        uint64 noticePeriod;
        uint64 verifierFee;
        uint64 verifierFeeMax;
        uint64 verifierFeePending;
        uint64 verifierFeeEta;
        bool pqzOwnKey; // the three-key model (CTR-PQZ-0037): word 11
        bool pqzOpening; // word 12, read by the UA registry for a class `offchain-token` record (CTR-UA-0043)
    }

    /// @notice `amount` and `recipient` of the signed `mtxUnshield`: one calldata struct keeps those two
    ///         within the legacy code generator's stack (evm-size-levers.md §7); the signed struct keeps both fields flat.
    struct Payout {
        uint256 amount;
        bytes32 recipient;
    }

    /// @notice `pqzAccount` (pq-zero-knowledge.md §9.4; plan 5h D2 / D3, D13; per key version since group 3g, `sendCounter`
    ///         the UA's, one for every version): the counters, the `acc` reference (`accBlob`,
    ///         0 for `Trivial(0)`; ignored while `flags & 1`, the materialised `acc`), `flags` (1 MATERIALISED, 2 / 4 the
    ///         prepared halves), `accHash` (the keccak of the materialised `acc`'s
    ///         packed stream, P46: `PqzCt.CTP` bytes; stale once a debit clears flag 1), `lastDebit` (group 3h, PP-2: the
    ///         counter + 1 of this account's last debit, 0 = none; `accBlob` is that debit's blob).
    struct AccountState {
        uint64 pendingCount;
        uint64 rolled;
        uint64 floor;
        uint64 cleared;
        address accBlob;
        uint32 accUnits;
        uint8 flags;
        uint64 sendCounter;
        bytes32 accHash;
        uint64 lastDebit;
        uint64 rollSeq; // CTR-PQZ-0041: the next signed rollover's `rollSeq` (opening tokens)
    }

    /// @notice `pqzDebitRecord` (group 3h, pqz-proof-path spec §2.2, PP-2): the debit of `(ua, counter)` as recorded:
    ///         `prevBlob` the same `(ua, keyVersion)` account's previous debit's blob (0 for its first), `p`, `deltaP = p −
    ///         p_prev` (`p_prev` that debit's `p`, 0 for the first), the `proofStore` in force, `shieldIn`, the debited
    ///         `keyVersion`, `prevCounter` the counter of that previous debit (`hasPrev` false: none, `prevCounter` 0).
    ///         `T` of the debit is `prevBlob`'s `(u, v_f)` + `pending[ua][keyVersion][p − deltaP, p)` +
    ///         `Trivial(digits(shieldIn))` (spec §2.3). CTR-PQZ-0082: `proofHash` the hash of the debit's proof, on every
    ///         token.
    struct DebitRecordView {
        address prevBlob;
        uint64 p;
        uint16 deltaP;
        uint8 proofStore;
        uint64 shieldIn;
        uint64 keyVersion;
        uint64 prevCounter;
        bool hasPrev;
        bytes32 proofHash;
    }

    /// @notice PFS-0009: the id whose public balance or underlying paid (a contract that called; the signer, never the relayer), and
    ///         what it shielded into the slot in a row, in shielded units.
    struct ShieldPayer {
        bytes32 payer;
        uint64 amount;
    }

    /// @notice Proven credit `index` of `(ua, keyVersion)` (group 3g: the receiver's current version); its bytes `u ‖ v_t`
    ///         are in state (`pqzPendingCt`, the op blob of `entryRef`; plan 5h D1 / D2).
    event Credited(bytes32 indexed ua, uint64 indexed index, uint64 keyVersion, bytes32 entryRef);
    /// @notice Every debit (D12, review N4) of `(ua, keyVersion)`: `rolled = floor = p`, `acc` now references `blob` (the op
    ///         blob).
    event Debited(bytes32 indexed ua, uint64 keyVersion, uint64 rolled, uint64 floor, address blob);
    /// @notice A rollover of `(ua, keyVersion)` (group 3g, in place of the shared `RolledOver`).
    event PqzRolledOver(bytes32 indexed ua, uint64 indexed keyVersion, uint64 rolled, uint32 accUnits, bytes32 accHash);
    /// @notice CTR-PQZ-0041: pending entry `index` of `(ua, keyVersion)` skip-marked by its holder's signed rollover.
    event PqzSkipped(bytes32 indexed ua, uint64 indexed keyVersion, uint64 index);

    error BadInit();
    /// @notice PWR-0011: a public creation (`creatorId == pad(factory())`) whose pool resolved to off.
    error PublicWrapNeedsPool();
    /// @notice PWR-0011: a public creation on an env registry with no home for `0x0142`, or whose home's `0x0142` verifier
    ///         does not answer the release's `PqzSet.PQZL_ID`.
    error PublicWrapNeedsKeyKind(uint16 kind);
    /// @notice PWR-0011: a public creation whose proof system is not the release set's PQZL.
    error PublicWrapNeedsPqzl();
    /// @notice PWR-0010: `publicWrapConfig` of a confidential token of this factory (kinds 2-5, 10-13).
    error UnderlyingConfidential(address underlying);
    /// @notice PWR-0016, the publish order on-chain (a kind 4 / 5 pool release's `validateEnv` under an env with a
    ///         verifier): the env's verifier not bound to `PqzSafety.PQZ` (its `PRECOMPILE()` read; op 6 is not asked,
    ///         PWR-0016's Change of 2026-12-16); op 15 failing (a starved call too); op 15 answered with anything but
    ///         the set's `POOL_SELFTEST`.
    error PublishEnvVerifierNoPrecompile();
    error PublishPrecompileUnread();
    error PublishPoolScheduleNotInForce();
    /// @notice CTR-PQZ-0039 / CTR-PQZ-0014's Change: an op the token's class does not offer (op 7 and the `RECEIVER_X` / `AUDITOR`
    ///         disclosures on an opening token; the signed rollover on a token without the opening).
    error OpUnsupported();
    /// @notice CTR-PQZ-0041: the public rollover on an opening token (only its holder rolls, `mtxRollOverSigned`).
    error RollOverSignedOnly();
    /// @notice CTR-PQZ-0041: a skip index not strictly ascending or outside `[rolled, pendingCount)`.
    error SkipRange(uint256 index);
    /// @notice CTR-PQZ-0041: a skip index naming a TRIVIAL entry (public amount, never marked).
    error SkipTrivial(uint256 index);
    /// @notice `init` with the PQZH proof system at a set without PQZH value tokens (`PqzSet.PQZH_VALUE`): no debit of
    ///         such a token fits one transaction (C2-1; owner 2026-10-27, C0-2).
    error PqzhValueUnsupported();
    /// @notice A PQZH value token refuses a holder that is not a single-key `mldsa44` / `mldsa65` / `fndsa512` / `mldsa87` /
    ///         `fndsa1024` UA on every entry that creates its pending entry (shield, op 1 and op 7 legs; owner 2026-10-27, C0-2).
    error PqzhHolderKind(bytes32 ua, uint16 kind);
    error BadDisclosureMode(uint8 mode);
    error BadAuditorMode(uint8 mode);
    error AccountNotRegistered(bytes32 ua);
    error AmountOutOfRange(uint256 amount, uint256 max);
    error AmountNotScaled(uint256 minted, uint256 shieldScale);
    /// @notice A part of the wrong length for the op, the form or the auditor copies (`length`, its length).
    error BadPayload(uint256 length);
    error NonCanonical();
    error Expired(uint256 validUntilBlock);
    error SelfTransfer();
    error BadRecipientCount(uint256 legs);
    error DuplicateRecipient(bytes32 ua);
    error ZeroRecipient();
    error RefreshRecipient(bytes32 recipient);
    error PendingRange(uint256 p, uint256 floor, uint256 pendingCount);
    error InlineTooFar(uint256 n);
    error UnitsInvariant();
    error AuditorRequired();
    error AuditorForbidden();
    /// F-4: with the auditor copies on, the auditor UA is neither the sender nor a recipient (op 1, op 7)
    error AuditorAsParty(bytes32 ua);
    /// @notice ABS-0001: the named auditor's key moved between the signing and the landing. Final when `signedVersion <
    ///         currentVersion`, for a version only grows; the other way it is a key version the chain does not hold (yet).
    error AuditorKeyMoved(bytes32 auditorUA, uint64 signedVersion, uint64 currentVersion);
    /// @notice ABS-0003: the entry's auditor has another key than the one it consented with; it is enrolled again.
    error AuditorConsentRequired(bytes32 auditorUA);
    error TransferEntryDisabled(uint8 disclosureMode);
    error AuthRejected();
    error ProofRejected();
    error RollOverRange(uint256 n);
    /// @notice `acc` holds `K_MAX − 1` units: refresh (plan 5h D8).
    error CapReached(bytes32 ua);
    /// @notice Entry `index` is younger than `ROLL_AGE` blocks (D6).
    error RollTooYoung(uint256 index);
    /// @notice A rollover before `mtxPrepareAcc` wrote both halves of the account's `acc` words (D8).
    error AccNotPrepared(bytes32 ua);
    /// @notice A shared `u` (any `u_g`, a burn's `u'`) all zero (D24, Codex T2 CHAIN-01).
    error ZeroU();
    error UnknownEntry(bytes32 entryRef);
    /// @notice An op 7 `decoyFee` below the token's `minDecoyFee`, or `≥ 2^64` (owner 2026-10-20).
    error DecoyFeeOutOfRange(uint256 decoyFee, uint256 minDecoyFee);
    /// @notice Group 3g (KV-9): two keys a statement names are equal (`ua` the owner of the later one).
    error KeyReused(bytes32 ua);
    /// @notice Group 3g (KV-8): a debit of a stale version other than the migration (op 1 to itself) or a refresh.
    error StaleKeyVersion(bytes32 ua, uint64 keyVersion, uint64 current);
    /// @notice Group 3g (KV-8, KV-11): a key version above current (a debit), or not stored (a disclosure).
    error KeyVersionUnknown(bytes32 ua, uint64 keyVersion);
    /// @notice Group 3h (PP-2): no debit of `ua` with this counter (`counter ≥ sendCounter`).
    error DebitRecordUnknown(bytes32 ua, uint64 counter);
    /// @notice Group 3h (PP-4): a `proofStore` other than 0 `NONE` and 1 `LOG`.
    error ProofStoreInvalid(uint8 proofStore);
    /// @notice CTR-PQZ-0082: a `pqzProofCarry` other than 0 `PROOF` and 1 `HASH`.
    error PqzProofCarryInvalid(uint8 pqzProofCarry);
    /// @notice CTR-PQZ-0082: `proofStore` `LOG` on a `HASH` token (at creation or by its setter): its transactions may carry none to log.
    error ProofStoreNeedsProof();
    /// @notice CTR-PQZ-0082: an empty `proof` on an `OFFCHAIN` token whose `pqzProofCarry` is `PROOF`.
    error PqzProofMissing();
    /// @notice Group 3h (spec §4.2, PP-4, C7): under `proofStore` `LOG`, each debit's verified statement header (its first 640
    ///         bytes; a taxed payment's 1,024, PTX-0034) and the calldata proof, `blob` the debit's op blob, `sendCounter` its counter (the record's key).
    event PqzDebitProof(
        address indexed blob, bytes32 indexed ua, uint64 indexed sendCounter, bytes header, bytes proof
    );
    /// @notice Group 3h (spec §5, O10): a holder of bit 24 changed the mode, effective from the next debit.
    event ProofStoreSet(uint8 previous, uint8 next);
    /// @notice Bit 32 (CTR-PQZ-0043): a holder proposed `newAuditor` as the auditor of `epoch`; it applies at `eta` on the same
    ///         holder's confirm, within 7 days (at once when the delay is 0).
    event AuditorUAProposed(uint32 epoch, bytes32 newAuditor, bytes32 proposer, uint64 eta);
    /// @notice The auditor UA from `epoch` on; `previousAuditor` stays the auditor of every earlier entry since its epoch.
    event AuditorUASet(uint32 epoch, bytes32 previousAuditor, bytes32 newAuditor);

    // ---- group 3f, PQZ verifier mode (spec §3-§5; CTR-PQZ-0027..0029 drafts)
    /// @notice An accepted proof in `OFFCHAIN` mode: the verifier's verdict over `statementHash` and `proofHash` at its epoch.
    event PqzVerified(bytes32 statementHash, bytes32 proofHash, bytes32 verifier, uint32 pqzVerifierEpoch);
    /// @notice A transfer of the verifier proposed by the owner; confirmable by its proposer in `[eta, eta + noticePeriod]`.
    event PqzVerifierProposed(bytes32 current, bytes32 next, uint64 eta);
    /// @notice The verifier, its shape and its epoch written (a confirmed transfer, or at once with a notice period 0).
    event PqzVerifierSet(bytes32 previous, bytes32 next, uint32 pqzVerifierEpoch);
    /// @notice A live pending transfer deleted by the owner.
    event PqzVerifierCancelled(bytes32 next);

    /// @notice `ConfidentialConfig.pqzVerifyMode` neither 0 `PRECOMPILE` nor 1 `OFFCHAIN`.
    error PqzVerifyModeInvalid(uint8 mode);
    /// @notice A verifier field set against the mode (`PRECOMPILE` with a verifier or fixed, `OFFCHAIN` without one), or a
    ///         verifier op on a `PRECOMPILE` token.
    error PqzVerifyConfigInvalid();
    /// @notice A derived verifier not registered on this chain's registry (`kindOf = 0`).
    error PqzVerifierUnregistered(bytes32 ua);
    /// @notice A verifier (or an `msig` verifier's member) of a kind outside spec §4.1's table: the EIP-2537 and bn254
    ///         kinds, `zether-bls12381`, a native id with code (`EVM_CONTRACT`), a nested `msig`, ...
    error PqzVerifierKind(uint16 kind);
    /// @notice A verifier whose verdict check cannot fit one transaction with the costliest verdict entry (CTR-PQZ-0028's
    ///         Change of 2026-12-16): `W + ⌊W / 63⌋ + 5,000 + REST + 16·A > txGasCap()` or `REST_FLOOR + 64·A > txGasCap()`,
    ///         taken at init, a proposal and a confirm.
    error PqzVerifierGas();
    /// @notice A fixed verifier: no transfer, no revocation (owner 2026-11-06, Q1).
    error PqzVerifierFixed();
    /// @notice A transfer to the current verifier.
    error PqzVerifierSame();
    /// @notice The verifier's shape (a native id's code, an `msig`'s structure, accepted slots, native members' code) is not
    ///         the one frozen at its assignment: every `OFFCHAIN` proof refuses until a transfer re-assigns.
    error PqzVerifierChanged();
    /// @notice The verifier was revoked: every proof-carrying op refuses until a transfer sets a new one.
    error PqzVerifierRevoked();
    /// @notice The confirm of a transfer before its `eta`.
    error PqzVerifierNotReady(uint64 eta);
    /// @notice Another verifier proposed while `pending` is live.
    error PqzVerifierPending(bytes32 pending);
    /// @notice The five-argument disclosure (`verifyTransferAmount` without a verdict) on an `OFFCHAIN` token: cannot verify.
    error PqzVerdictRequired();
    /// @notice The verifier's signature over the verdict refused by the registry.
    error PqzVerdictRejected();
    /// @notice A verdict field not the token's: `field` its index in `PqzVerdict` (0 token, 1 chainId, 2 proofSystemId,
    ///         3 statementHash, 4 proofHash, 5 pqzVerifierEpoch, 6 validUntil: below the block's timestamp).
    error PqzVerdictMismatch(uint8 field);

    // ---- round 3t, the verifier fee (CTR-PQZ-0036, spec 2026-11-11-verifier-fee §7)
    /// @notice An increase of the verifier fee proposed by the admin; confirmable by its proposer in `[eta, eta + noticePeriod]`.
    event VerifierFeeProposed(uint64 current, uint64 next, uint64 eta);
    /// @notice The verifier fee written (a decrease, a confirmed increase, an increase at notice 0); `previous == next` is the
    ///         cancel of a live pending increase.
    event VerifierFeeSet(uint64 previous, uint64 next);
    /// @notice `verifierFee > verifierFeeMax` at init, or a setter's `next` above the immutable cap.
    error VerifierFeeAboveMax(uint64 fee, uint64 max);
    /// @notice Another increase proposed while `pending` is live.
    error VerifierFeePending(uint64 pending);
    /// @notice The current fee with no live pending increase to cancel.
    error VerifierFeeSame();
    /// @notice The confirm of an increase before its `eta`.
    error VerifierFeeNotReady(uint64 eta);

    /// @notice Multi-recipient, in the token's default storage mode. Every proof-carrying entry takes the verdict pair last
    ///         (group 3f, spec §5.3): empty and never read on a `PRECOMPILE` token, required on an `OFFCHAIN` one. Every payment
    ///         names its auditor (ABS-0001, ABS-0015): `auditorUA` on the token's list now, `auditorKeyVersion` its key's
    ///         current version, `auditorCheck` 0 none, 1 the sender's assigned auditor, 2 every recipient's; `pqzAuth` signs
    ///         the three, and they are 0 without the auditor copies.
    function mtxConfidentialTransfer(
        PqzMultiArgs calldata t,
        bytes32 auditorUA,
        uint64 auditorKeyVersion,
        uint8 auditorCheck,
        bytes calldata proof,
        IUARegistry.UASig calldata pqzAuth,
        bytes calldata accHint,
        PqzSignedVerdict calldata pqzVerdict
    ) external returns (bytes32 entryRef);
    /// @notice Multi-recipient, commit-reveal on every token.
    function mtxConfidentialTransferCompact(
        PqzMultiArgs calldata t,
        bytes32 auditorUA,
        uint64 auditorKeyVersion,
        uint8 auditorCheck,
        bytes calldata proof,
        IUARegistry.UASig calldata pqzAuth,
        bytes calldata accHint,
        PqzSignedVerdict calldata pqzVerdict
    ) external returns (bytes32 entryRef);
    /// @notice Single-recipient, in the token's default storage mode.
    function mtxConfidentialTransferSingle(
        PqzTransferArgs calldata t,
        bytes32 auditorUA,
        uint64 auditorKeyVersion,
        uint8 auditorCheck,
        bytes calldata proof,
        IUARegistry.UASig calldata pqzAuth,
        bytes calldata accHint,
        PqzSignedVerdict calldata pqzVerdict
    ) external returns (bytes32 entryRef);
    /// @notice Single-recipient, commit-reveal on every token.
    function mtxConfidentialTransferSingleCompact(
        PqzTransferArgs calldata t,
        bytes32 auditorUA,
        uint64 auditorKeyVersion,
        uint8 auditorCheck,
        bytes calldata proof,
        IUARegistry.UASig calldata pqzAuth,
        bytes calldata accHint,
        PqzSignedVerdict calldata pqzVerdict
    ) external returns (bytes32 entryRef);
    /// @notice `amount` shielded units out as `amount · shieldScale` public units from `SHIELD_POOL` to `recipient`: a
    ///         native address as its zero-padded id, or a registered SIGNING UA (credited on the UA ledger); the pools
    ///         are refused. PQZ: `amount = 0` with `recipient = 0` is a refresh.
    function mtxUnshield(
        PqzBurnArgs calldata b,
        uint256 amount,
        bytes32 recipient,
        bytes calldata proof,
        IUARegistry.UASig calldata pqzAuth,
        bytes calldata accHint,
        PqzSignedVerdict calldata pqzVerdict
    ) external;
    /// @notice The account of `(ua, keyVersion)` (pq-zero-knowledge.md §9.4): counters, the `acc` reference, `accUnits`, flags,
    ///         the UA's `sendCounter`, `accHash`, `lastDebit` (group 3h).
    function pqzAccount(bytes32 ua, uint64 keyVersion) external view returns (AccountState memory);
    /// @notice Group 3h (PP-2): the record of `ua`'s debit with counter `counter` (`DebitRecordUnknown` without one).
    function pqzDebitRecord(bytes32 ua, uint64 counter) external view returns (DebitRecordView memory);
    /// @notice Group 3h (PP-4): the `proofStore` the next debit runs under, 0 `NONE` or 1 `LOG` (absent before 3h: the release
    ///         probe, C9).
    function proofStore() external view returns (uint8);
    /// @notice CTR-PQZ-0082: 0 `PROOF`, every proof-carrying transaction carries its proof; 1 `HASH` (`OFFCHAIN` only), each may
    ///         carry it or leave `proof` empty, the verdict's `proofHash` then standing for it. Fixed at creation.
    function pqzProofCarry() external view returns (uint8);
    /// @notice Group 3h (spec §5, O10): a holder of bit 24 `PQZ_PROOF` sets the mode the next debit runs under, `NONE`
    ///         or `LOG`; the current value is a no-op (no event). Through the router as `mtxSetProofStore`.
    function setProofStore(uint8 next, bytes32 chainUid_) external;
    /// @notice Bit 32 `AUDITOR` (CTR-PQZ-0043, CTR-GOV-0031): a holder proposes `newAuditor` as the auditor of `epoch`
    ///         (`auditorEpoch + 1`), then confirms it with the same call after `max(factory noticePeriod, grantDelay)` and
    ///         within 7 days; the current auditor as `newAuditor` cancels the holder's own proposal. `consent` is
    ///         `newAuditor`'s signature (`requireAuthorized`, purpose `PURPOSE_AUDITOR_CONSENT`) over the typed
    ///         `AuditorConsent(address token,bytes32 auditor,uint32 epoch,bytes32 chainUid)` of this token; it and the new
    ///         auditor's key of the token's class and scope (proven where the registry has a `0x0142` verifier; on an opening
    ///         token with its opening KEM key) are checked at the proposal and at the apply.
    function setAuditorUA(bytes32 newAuditor, uint32 epoch, IUARegistry.UASig calldata consent, bytes32 chainUid_)
        external;
    // The token's auditor list and its assignments (ABS-0003 to ABS-0006): a holder of bit 32, its chain word, one use a call.
    /// @notice `auditor` joins the list after the same delay as `setAuditorUA`, or comes back with a new consent. `consent` is its
    ///         signature (purpose `PURPOSE_AUDITOR_CONSENT`) over the typed `AuditorListConsent(address token,bytes32
    ///         auditor,uint64 keyVersion,bytes32 chainUid)` of this token, `keyVersion` its current one; its key as at
    ///         `setAuditorUA`, no other auditor's (`KeyReused`).
    function enrolAuditorUA(bytes32 auditor, IUARegistry.UASig calldata consent, bytes32 chainUid_) external;
    /// @notice A disabled entry back on the list after the delay, its key unchanged (`AuditorConsentRequired`).
    function enableAuditor(bytes32 auditorUA, bytes32 chainUid_) external;
    /// @notice An enabled or waiting entry off the list at once.
    function disableAuditor(bytes32 auditorUA, bytes32 chainUid_) external;
    /// @notice `ua`'s own auditor, 0 for none.
    function setUaAuditor(bytes32 ua, bytes32 auditorUA, bytes32 chainUid_) external;
    /// @notice The group `ua` belongs to, 0 for none.
    function setUaAuditorGroup(bytes32 ua, uint32 group, bytes32 chainUid_) external;
    /// @notice The auditor of `group` (1 or more), 0 for none.
    function setGroupAuditor(uint32 group, bytes32 auditorUA, bytes32 chainUid_) external;
    /// @notice Whether a payment may name `auditorUA` now, and whether as the shared auditor.
    function auditorListed(bytes32 auditorUA) external view returns (bool listed, bool shared);
    /// @notice The entry: enabled (it counts from `eta` on) and the key version its auditor consented with.
    function listedAuditor(bytes32 auditorUA) external view returns (bool enabled, uint64 eta, uint64 keyVersion);
    /// @notice The auditor of `ua` now (ABS-0002): its own (`level` 2), its group's (1), the shared one (0); the current version
    ///         of that auditor's key.
    function auditorOf(bytes32 ua) external view returns (uint8 level, bytes32 auditorUA, uint64 keyVersion);
    /// @notice The stored assignment and group of `ua`, whether or not the auditor is enabled.
    function uaAuditorState(bytes32 ua) external view returns (bytes32 auditorUA, uint32 group);
    function groupAuditor(uint32 group) external view returns (bytes32 auditorUA);
    /// @notice The record of an audited entry (ABS-0008): the list auditor's UA, 0 for the shared auditor's.
    function entryAuditorUA(bytes32 entryRef) external view returns (bytes32 auditorUA);
    /// @notice The record's word: `shared` (written on a token created with bit 32), the payment's flag, the shared line's epoch.
    function entryAuditorMeta(bytes32 entryRef) external view returns (bool shared, uint8 auditorCheck, uint32 epoch);
    /// @notice The recorded auditor of `entryRef` (ABS-0008, CTR-PQZ-0043): the list auditor, else the shared one of the recorded
    ///         epoch; an unknown or opt-out `entryRef` answers epoch 0's.
    function auditorUAOf(bytes32 entryRef) external view returns (bytes32);
    /// @notice The current `auditorEpoch` and the stored proposal (set-auditor spec §8): `pending` the proposed UA; `status`
    ///         0 none, 1 waiting, 2 confirmable (`[eta, eta + 7 days]`), 3 expired, 4 void (its proposer lost the bit, or bit
    ///         32 is off: then `pending`, `eta` and `proposer` read 0).
    function auditorState()
        external
        view
        returns (uint32 epoch, bytes32 pending, uint64 eta, bytes32 proposer, uint8 status);
    /// @notice Pending slot `i` of `(ua, keyVersion)`: `blob(160) ‖ uOff(16) ‖ vOff(16) ‖ block(64)`, for every `i <
    ///         pendingCount` (group 3h PP-1: kept for good); 0 for an unwritten index. Bit 63 of `block` is the skip mark
    ///         (CTR-PQZ-0041): the creation block is `block & (2^63 − 1)`. A shield's slot (`vOff = 0`) has the shields of one block
    ///         summed in the low 64 bits of `blob` and, in `uOff`, the number of its payers' records less one (PFS-0009).
    function pqzPending(bytes32 ua, uint64 keyVersion, uint64 i) external view returns (uint256);
    /// @notice PFS-0009: who paid the shields summed in slot `index`, in their order, from record `from` on, at most `max`; the
    ///         amounts sum to the slot's. Empty for a proven credit's slot, an unwritten one and `from` past the end.
    function pqzShieldPayers(bytes32 ua, uint64 keyVersion, uint64 index, uint256 from, uint256 max)
        external
        view
        returns (ShieldPayer[] memory);
    /// @notice The `acc` ciphertext of `(ua, keyVersion)` from state.
    function pqzAcc(bytes32 ua, uint64 keyVersion) external view returns (bytes memory);
    /// @notice Entry `i` of `(ua, keyVersion)` as a ciphertext from state.
    function pqzPendingCt(bytes32 ua, uint64 keyVersion, uint64 i) external view returns (bytes memory);
    /// @notice The op blob of a transfer as stored (empty if unknown).
    function pqzEntryBlob(bytes32 entryRef) external view returns (bytes memory);
    /// @notice Anyone: the next `n` entries (`1 ≤ n ≤ ROLL_MAX`) of `(ua, keyVersion)` into its `acc` (group 3g, KV-10;
    ///         `IConfidentialToken`'s two-argument form is Zether's only).
    function mtxRollOver(bytes32 ua, uint64 keyVersion, uint256 n) external;
    /// @notice Anyone, once per account and half (0, 1) before its first rollover (idempotent; plan 5h D8), per key version.
    function mtxPrepareAcc(bytes32 ua, uint64 keyVersion, uint256 half) external;
    /// @notice CTR-PQZ-0041, on an opening token only (`OpUnsupported` elsewhere): the holder's rollover of `n` entries of
    ///         `(ua, keyVersion)` (`n = 0`: marks only) with the skip marks `skip` (strictly ascending, in `[rolled,
    ///         pendingCount)`, credits), signed by `ua` (`ownerSig`, purpose `zether-auth`) over the typed `PqzRollOver`
    ///         in the token's domain: `rollSeq` and `rolled` from state, `entriesHash` over the entries' contents. Anyone
    ///         submits; relayed on both paths with any fee, 0 included.
    function mtxRollOverSigned(
        bytes32 ua,
        uint64 keyVersion,
        uint64 n,
        uint64[] calldata skip,
        uint64 validUntilBlock,
        IUARegistry.UASig calldata ownerSig
    ) external;
    /// @notice CTR-PQZ-0041: whether pending entry `index` of `(ua, keyVersion)` carries the skip mark (bit 63 of its
    ///         `pqzPending` slot's block field).
    function pqzSkipped(bytes32 ua, uint64 keyVersion, uint64 index) external view returns (bool);
    /// @notice Group 3f (spec §4.2-§4.4): the owner's verifier transfer (propose, confirm after the notice), its cancel,
    ///         the immediate revocation; the verifier's configuration. `chainUid_` the token's chain word (`ChainUidMismatch`,
    ///         CTR-GOV-0028), checked after the caller (`NotProposer`, `NotAdmin`) and before any write.
    function pqzSetVerifier(bytes32 next, bytes32 chainUid_) external;
    function pqzCancelVerifier(bytes32 chainUid_) external;
    function pqzRevokeVerifier(bytes32 chainUid_) external;
    function pqzVerifyConfig() external view returns (PqzVerifyConfig memory);
    /// @notice PFS-0015: the version of `verifierFee` in force (0: the token never had a fee), and the fee of a version with the block
    ///         and the time from which it is in force. The versions count from 1; the first whose block is 0 is past the last one.
    function verifierFeeVersion() external view returns (uint16);
    function verifierFeeAt(uint16 version) external view returns (uint64 fee, uint64 fromBlock, uint64 inForceFrom);
    /// @notice PFS-0031: the verifier of a `pqzVerifierEpoch`; 0 for a revoked epoch, one not reached, and on a `PRECOMPILE` token.
    function verifierAt(uint32 epoch) external view returns (bytes32);
    /// @notice Round 3t (CTR-PQZ-0036): the admin sets an `OFFCHAIN` token's verifier fee within `[0, verifierFeeMax]`: a
    ///         decrease (to 0 included) at once, an increase proposed by the first call and confirmed by the same call of the
    ///         same proposer in the same admin generation within `[eta, eta + noticePeriod]`; the current value cancels a live
    ///         pending increase. Through the router as `mtxSetVerifierFee`. `chainUid_` the token's chain word
    ///         (`ChainUidMismatch`, CTR-GOV-0028), checked after the caller and before any write.
    function setVerifierFee(uint64 next, bytes32 chainUid_) external;
}

/// @title `mtxUnshieldUnwrap` of `WRAPPED_PQZ`, its explicit form (typed-signing Appendix X.3).
interface IPqzWrappedToken is IConfidentialWrappedToken {
    /// @notice `mtxUnshield`'s debit of `x.amount`, then leg `x.underlying` pays `⌊amount·shieldScale·den/num⌋ ≥ minOut`
    ///         to `x.recipient`: a native address, or a derived UA in the leg's own UA ledger (`transferToUA`;
    ///         `UALegNotLedger` otherwise).
    function mtxUnshieldUnwrap(
        IPqzToken.PqzBurnArgs calldata b,
        Unwrap calldata x,
        bytes calldata proof,
        IUARegistry.UASig calldata pqzAuth,
        bytes calldata accHint,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) external;
}
