// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {GovernanceLib} from "../governance/GovernanceLib.sol";
import {GovernanceBits} from "../governance/GovernanceBits.sol";
import {TokenStore} from "../metatx/TokenStore.sol";

// Positions in `IFactoryToken.Env.deps` (plan 5g-Z2): the `*_ZETHER` kinds' transfer, burn and inner-product verifiers
// and `ZetherDisclosure` of one curve (CTR-ZTH-0020), then (ZAP-0009, owner 2026-12-06) the Zether pool's verifier set, carried
// only by a release with the pool; the `*_PQZ` kinds' `PqzKeyVerifier`.
uint256 constant ENV_ZETHER_TRANSFER = 0;
uint256 constant ENV_ZETHER_BURN = 1;
uint256 constant ENV_ZETHER_INNER_PRODUCT = 2;
uint256 constant ENV_ZETHER_DISCLOSURE = 3;
uint256 constant ENV_ZETHER_POOL = 4;
uint256 constant ENV_PQZ_VERIFIER = 0;
// the PQZ pool's sink key pointer (PQP-0005): an SSTORE2 pointer of `pk_pool`, one per chain and set; absent (one dep) or 0
// on a release whose tokens get no pool
uint256 constant ENV_PQZ_POOL_SINK = 1;

/// @title What `OpenFactory` needs from every token implementation (CTR-TOK-0025, CTR-TOK-0029; plan 5g-Z2, chain-neutral spec
///        §2): chain-neutral code (`constructor(address factory_, bytes implArgs)`: the same bytes and address on every
///        chain), the instance's chain values in its own code (`ChainEnv`, appended to the clone by the factory and exposed
///        by `chainEnv()`), one generic `initialize(creatorId, version, initArgs)` the factory calls in the SAME call as
///        the clone's creation, `kind()` and `validateEnv`. The factory also reads `factory()` at deployment and
///        `chainUid()`, `features()`, `lockedFeatures()`, `admin()`, `underlyings()` after `initialize` (the post-check,
///        provenance, the index). The kinds of this repository take `initArgs = abi.encode(TokenConfig)`; a later version
///        may take another encoding without a factory change.
interface IFactoryToken {
    /// @notice The registrar's deployment environment of a release (owner 2026-10-20, CTR-ZTH-0020; chain-neutral spec §2.1):
    ///         the chain values the factory publishes per kind and version (`OpenFactory.publishTokenEnv`), never changed.
    ///         `registry` the UA registry (0 = none; its `chainUid()` must be the factory's); `deps` the kind's dependencies
    ///         by position (`*_ZETHER`: `ENV_ZETHER_*`; `*_PQZ`: `ENV_PQZ_VERIFIER`; plain kinds and the DEX: none; at most
    ///         5); `params` a generic class's chain values by documented position (at most 2); `libs` the linked
    ///         libraries of the code, each checked against `libCodeHashes` (`extcodehash`) when a release is deployed.
    ///         The factory's own values (`chainUid`, the router, its address) are not in it: it fills them.
    struct Env {
        address registry;
        address smartKeyAccountImpl;
        bool hedera;
        address[] deps;
        bytes32[] params;
        address[] libs;
        bytes32[] libCodeHashes;
    }

    /// @notice The chain values of one instance (CTR-TOK-0029): the factory composes it from its own `chainUid` and
    ///         `govRouter` and the release's `Env`, and appends it to the clone's runtime code (`ChainEnvCode`); never a
    ///         parameter of an entry a caller reaches. `govRouter` this chain's `GovernanceRouter` (0 = none): a call
    ///         from it acts for the UA it authenticated.
    struct ChainEnv {
        bytes32 chainUid;
        address registry;
        address govRouter;
        address smartKeyAccountImpl;
        bool hedera;
        address[] deps;
        bytes32[] params;
    }

    /// @notice `initialize` on code that is not a clone with a well-formed env (counts within the bounds, the length
    ///         exact, `chainUid` not 0): the implementation, or a clone made outside the factory (Fable P3-4).
    error EnvMissing();

    /// @notice One leg of an `WRAPPED*` kind: `underlying` (`address(0)` = the native coin, CTR-TOK-0026), rate
    ///         `num/den` (CTR-TOK-0004). `uint256` so a value `≥ 2^96` reverts `RateInvalid` instead of failing to decode.
    struct Leg {
        address underlying;
        uint256 num;
        uint256 den;
    }

    /// @notice With `RATE_ADJUSTABLE`: `2 days ≤ rateDelay ≤ 30 days`, `1 ≤ maxRateStepBps ≤ 1000`; without: both 0.
    struct RateConfig {
        uint32 rateDelay;
        uint16 maxRateStepBps;
    }

    /// @notice The confidential kinds (`*_ZETHER`, `*_PQZ`) only; every other kind requires it empty. `maxShielded` (the total cap, `≤ 2^54`) and
    ///         `confidentialFee` (the inner fee, `< 2^64` and `< maxShielded`) are per token (CTR-ZTH-0004, CTR-ZTH-0005).
    ///         The two modes are fixed for the token's life (CTR-ZTH-0038, CTR-ZTH-0042): `disclosureMode` 0 `BUNDLE` (the
    ///         default: every transfer entry, `mtxConfidentialTransfer` stores the record) or 1 `COMPACT` (commit-reveal only);
    ///         `auditorMode` 0 `NONE` (no key, every `C_aud = O`), 1 `FULL` (key, every transfer includes the auditor)
    ///         or 2 `OPTIONAL` (key, the sender may leave the auditor out per transfer). `ZetherTypes` names the values.
    ///         The verifiers are not in it: they are the release's (`Env.deps`, CTR-ZTH-0020); the creator picks them by
    ///         picking the version.
    struct ConfidentialConfig {
        bytes auditorKey;
        uint256 shieldScale;
        uint256 maxShielded;
        uint256 confidentialFee;
        uint8 disclosureMode;
        uint8 auditorMode;
        /// Both layers (owner 2026-10-20): the least per-leg `decoyFee` a sender may put in a multi-recipient payload
        /// (PQZ op 7, CTR-PQZ-0025; Zether `mtxConfidentialTransfer*` multi); the sender's `decoyFee` goes to every leg's
        /// public balance. Immutable; 0 allowed (the default).
        uint256 minDecoyFee;
        /// `*_PQZ` kinds only (group 3f, PQZ verifier mode spec §3, AV-2; every other kind requires the three empty):
        /// `pqzVerifyMode` 0 `PRECOMPILE` (the default, the precompile's verdict) or 1 `OFFCHAIN` (a verdict signed by
        /// `pqzVerifierUA`), any other value `PqzVerifyModeInvalid`; `pqzVerifierUA` 0 in `PRECOMPILE`, the verifier UA in
        /// `OFFCHAIN`; `pqzVerifierFixed` false in `PRECOMPILE`, in `OFFCHAIN` true = fixed for ever, false = transferable
        /// with the factory's notice. A field set against the mode: `PqzVerifyConfigInvalid`. Immutable mode.
        uint8 pqzVerifyMode;
        bytes32 pqzVerifierUA;
        bool pqzVerifierFixed;
        /// `*_PQZ` kinds only (group 3h, pqz-proof-path spec §4.1, PP-4, C8; every other kind requires 0): where each debit's
        /// proof and its 640-byte header live besides the transaction's calldata: 0 `NONE` (the default, calldata only) or 1
        /// `LOG` (a `PqzDebitProof` event of the token); any other value `ProofStoreInvalid`. Changed later only through bit
        /// 24 `PQZ_PROOF` (`setProofStore`), effective at the next debit.
        uint8 proofStore;
        /// `*_PQZ` kinds in `OFFCHAIN` mode only (round 3t, CTR-PQZ-0036; every other kind and `PRECOMPILE` require both 0): the
        /// verifier fee each proof-carrying debit pays to the current verifier UA, in the fee word's unit, and its immutable cap.
        uint64 verifierFee;
        uint64 verifierFeeMax;
        /// `*_PQZ` kinds only (the three-key model, CTR-PQZ-0037; every other kind requires both false), immutable: the key
        /// class and the sealed opening. `PRECOMPILE`: both false (class `registry`). `OFFCHAIN`: `pqzOwnKey` false and
        /// `pqzOpening` true (class `offchain-shared`), or `pqzOwnKey` true with `pqzOpening` either way (class
        /// `offchain-token`). Any other combination: `PqzVerifyConfigInvalid`.
        bool pqzOwnKey;
        bool pqzOpening;
        /// The two anonymity designs' pool fields (PQP-0001, ZAP-0001; review X-4: `pqzPool` then `zetherPool`), each read by its
        /// own design's kinds only; the other design's must be empty (`ConfigFieldForOtherKind(4)`). On this release neither
        /// pool is built: a kind's own field in `DEFAULT` or `OFF` resolves to off, `CUSTOM` is `ConfigFieldForOtherKind(4)`.
        PqzPoolConfig pqzPool;
        ZetherPoolConfig zetherPool;
    }

    /// @notice PQP-0001, verbatim: the PQZ kinds' (4, 5, 12, 13) pool property; `mode` 0 `DEFAULT`, 1 `CUSTOM`, 2 `OFF`.
    struct PqzPoolConfig {
        uint8 mode;
        uint8 hashMatrix;
        uint8 hashKind;
        uint8 ragequitMode;
        uint8 associationMode;
        bytes32 aspUA;
        bool auditorLink;
        uint64[] denominations;
        uint64 maxFee;
    }

    /// @notice ZAP-0001, verbatim: the Zether kinds' (2, 3, 10, 11) pool property; `mode` 0 `DEFAULT`, 1 `CUSTOM`, 2 `OFF`.
    struct ZetherPoolConfig {
        uint8 mode;
        uint64[] denominations;
        uint8 ragequitMode;
        bool auditorLink;
        uint8 associationMode;
        bytes32 aspUA;
        uint8 depositProofSystem;
    }

    /// @notice Regulated-kinds spec §2.4: the regulated kinds' (8-13) only; a plain kind (0-5) refuses any set field
    ///         (`ConfigFieldForOtherKind(6)`). `complianceRegistry` ≠ 0 iff `ALLOWLIST` or `DENYLIST` (its code pinned by
    ///         the release); `requiredFlags` ≠ 0 iff `ALLOWLIST`; `deniedFlags` ≠ 0 iff `DENYLIST`; `termsHash` ≠ 0 iff
    ///         any of bits 5-10, 21. The regulated kinds check it at init.
    struct RegulatedParams {
        address complianceRegistry;
        uint64 requiredFlags;
        uint64 deniedFlags;
        bytes32 termsHash;
        bytes32 taxRecipient; // pay-meta-tax spec §6.2: != 0 iff bit 23 `TAX`
    }

    /// @notice CTR-TOK-0025. Fields of another kind must be empty (`ConfigFieldForOtherKind`), so a token never carries a
    ///         setting it ignores and the factory's underlying index never lies.
    struct TokenConfig {
        string name;
        string symbol;
        uint8 decimals;
        uint256 features;
        uint256 lockedFeatures;
        bytes32 admin; // a UA id (a native account: its padded address); 0 = no administration ever
        GovernanceLib.Roles roles; // initial holders, each only for a set flag
        uint256 initialSupply; // NORMAL* only
        address initialHolder; // NORMAL* only
        Leg[] legs; // WRAPPED* only, 1..8
        RateConfig rate; // WRAPPED* only, with RATE_ADJUSTABLE
        ConfidentialConfig conf; // *_ZETHER only
        uint64 grantDelay; // spec §1.6: the admin's two calls, at most 30 days; 0 = one call
        address rescueTo; // spec §6.2: with `RESCUABLE` only (0 there: SCAAS_DEV_RESCUE, CTR-GOV-0025), immutable;
        // never the token or a pool
        uint256 maxSupply; // WRAPPED* only, spec §5.2: the hybrid's cap, with `MINTABLE` only; 0 = no hybrid
        uint256 maxWrapSupply; // WRAPPED* only, CTR-GOV-0030: the wrap cap, 0 = none; <= maxSupply when that is not 0
        RegulatedParams reg; // *_REGULATED (8-13) only
    }

    /// @notice A field set for another kind (`field`: 1 initialSupply/initialHolder, 2 legs, 3 rate, 4 conf, 5 maxSupply /
    ///         maxWrapSupply, 6 reg).
    error ConfigFieldForOtherKind(uint8 field);

    /// @notice PQP-0002, ZAP-0002: a pool field refused, `field` its 1-based position in the kind's own pool struct (1 `mode`).
    error PoolConfigInvalid(uint8 field);

    /// @notice Called by the factory only, in the same call as the clone's creation, on a clone carrying its env
    ///         (`EnvMissing`); `creatorId` the creator's UA id (S3); `initArgs` is the creator's, opaque to the factory
    ///         (here `abi.encode(TokenConfig)`), decoded and validated by the implementation.
    function initialize(bytes32 creatorId, uint64 version, bytes calldata initArgs) external;

    /// @notice The token's underlyings in leg order, empty for the `NORMAL*` kinds: the factory's index reads it after
    ///         `initialize`.
    function underlyings() external view returns (address[] memory);

    /// @notice CTR-TOK-0021 kind of the implementation (and of every clone).
    function kind() external view returns (uint8);

    /// @notice This instance's env, decoded from its code; all zero on the implementation.
    function chainEnv() external view returns (ChainEnv memory);

    /// @notice The kind's checks of an env (the constructor checks before chain-neutral releases): reverts (`BadInit`)
    ///         unless this code can run on `env`. The factory calls it by `staticcall` once per release and chain.
    function validateEnv(ChainEnv calldata env) external view;
}

/// @dev PQP-0002 / ZAP-0002's rule for the fields after `mode`: the 1-based position of the first one set, 0 when none is.
function pqzPoolFirstSet(IFactoryToken.PqzPoolConfig memory p) pure returns (uint8) {
    if (p.hashMatrix != 0) return 2;
    if (p.hashKind != 0) return 3;
    if (p.ragequitMode != 0) return 4;
    if (p.associationMode != 0) return 5;
    if (p.aspUA != 0) return 6;
    if (p.auditorLink) return 7;
    if (p.denominations.length != 0) return 8;
    if (p.maxFee != 0) return 9;
    return 0;
}

/// @dev As `pqzPoolFirstSet`, for `ZetherPoolConfig`'s order (ZAP-0001).
function zetherPoolFirstSet(IFactoryToken.ZetherPoolConfig memory z) pure returns (uint8) {
    if (z.denominations.length != 0) return 2;
    if (z.ragequitMode != 0) return 3;
    if (z.auditorLink) return 4;
    if (z.associationMode != 0) return 5;
    if (z.aspUA != 0) return 6;
    if (z.depositProofSystem != 0) return 7;
    return 0;
}

/// @dev PQP-0001 / ZAP-0001 on a release that carries both pool fields and builds neither pool: the other design's field must be
///      empty (every field zero, `mode` too; `OFF` there is a set field), `ConfigFieldForOtherKind(4)`; the kind's own field:
///      `mode > 2` `PoolConfigInvalid(1)`, `CUSTOM` `ConfigFieldForOtherKind(4)`, `DEFAULT` and `OFF` with any other field
///      set `PoolConfigInvalid(<its position>)`, else accepted and off. `pqz`: the caller is a PQZ kind, else a Zether kind.
function requirePoolsUnbuilt(IFactoryToken.ConfidentialConfig memory c, bool pqz) pure {
    (uint8 ownMode, uint8 ownSet, uint8 otherMode, uint8 otherSet) = pqz
        ? (c.pqzPool.mode, pqzPoolFirstSet(c.pqzPool), c.zetherPool.mode, zetherPoolFirstSet(c.zetherPool))
        : (c.zetherPool.mode, zetherPoolFirstSet(c.zetherPool), c.pqzPool.mode, pqzPoolFirstSet(c.pqzPool));
    if (otherMode != 0 || otherSet != 0) revert IFactoryToken.ConfigFieldForOtherKind(4);
    if (ownMode > 2) revert IFactoryToken.PoolConfigInvalid(1);
    if (ownMode == 1) revert IFactoryToken.ConfigFieldForOtherKind(4);
    if (ownSet != 0) revert IFactoryToken.PoolConfigInvalid(ownSet);
}

/// @dev A kind with no pool design (0, 1, 8, 9): both pool fields empty, `ConfigFieldForOtherKind(4)`.
function poolsEmpty(IFactoryToken.ConfidentialConfig memory c) pure returns (bool) {
    return c.pqzPool.mode == 0 && pqzPoolFirstSet(c.pqzPool) == 0 && c.zetherPool.mode == 0
        && zetherPoolFirstSet(c.zetherPool) == 0;
}

/// @dev Regulated-kinds spec §2.4: a plain kind (0-5) refuses a set `reg` with `ConfigFieldForOtherKind(6)`; a regulated kind
///      (8-13) reads it. Every init path of the kinds calls it with the token's own `kind()`.
function requireRegOfKind(uint8 kind, IFactoryToken.RegulatedParams memory r) pure {
    if (
        kind < TokenStore.KIND_NORMAL_REGULATED
            && (r.complianceRegistry != address(0)
                || r.requiredFlags != 0
                || r.deniedFlags != 0
                || r.termsHash != 0
                || r.taxRecipient != 0)
    ) {
        revert IFactoryToken.ConfigFieldForOtherKind(6); // every field, `taxRecipient` too (Fable A-3)
    }
}
