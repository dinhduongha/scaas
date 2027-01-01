// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IGovernanceRouter} from "../governance/IGovernanceRouter.sol";
import {IOpenFactory} from "./IOpenFactory.sol";
import {OpenFactoryLib} from "./OpenFactoryLib.sol";
import {IFactoryToken} from "./IFactoryToken.sol";
import {ChainEnvCode} from "./ChainEnvCode.sol";
import {Create3} from "./Create3.sol";
import {ISCaaSDex} from "../dex/ISCaaSDex.sol";
import {SigCheck} from "../common/SigCheck.sol";
import {RescueLib} from "../governance/RescueLib.sol";
import {UAAdmin} from "../governance/UAAdmin.sol";
import {IUARegistry} from "../ua/IUARegistry.sol";

/// @title `OpenFactory` (CTR-TOK-0003, CTR-TOK-0025, CTR-TOK-0029): the one token factory of a chain (plan 5g-Z2), at the same
///        address on every chain.
/// @notice Anyone creates tokens and DEXes; the admin (a UA, `UAAdmin`: round 3r, CTR-GOV-0023) configures the chain once
///         (`configureChain`: `chain_uid`, the notice period, the router), publishes deployment environments
///         (`publishTokenEnv`, versioned per kind, never changed), approves releases by hash (`approve*`), from which anyone
///         deploys them from init code (`deployTokenImplementation`, `deployDexImplementation`: the factory's own
///         `CREATE2` of chain-neutral code, `abi.encode(factory, implArgs)` appended, so a release has the same address on
///         every chain; each linked library checked by code hash; the env checked by the release's `validateEnv`; the
///         native admin's own deploy is its own approval), enables kinds and deprecates releases: it has no power over any
///         token or DEX.
///         The catalogue is append-only; a release is usable `noticePeriod` seconds after its deployment, and a deprecated
///         one is no longer creatable (owner 2026-10-20). Creation is CREATE3 (chain-neutral spec §4) with the salt
///         `keccak256(abi.encode(creatorId, class, kind, salt))`: an EIP-1167 clone of the release with the instance's
///         `ChainEnv` appended to its code (`ChainEnvCode`), `initialize(creatorId, version, initArgs)` in the same call,
///         then `chainUid()` must be this factory's. `initArgs` and every kind-specific check (flags, legs, the Zether /
///         PQZ verifier and chain gates) are the implementation's. The admin is the trust root for code (an `msig` or a
///         PQ UA through the router after `configureChain`, spec §5.5). **Zether, PQZ and the admin are UNAUDITED.**
///         The index (CTR-TOK-0027, factory index spec §2): one record per created contract and two append-only lists per
///         class (all, by creator), written in the creating call, read by paged views; no owner information (round 3r
///         R1, CTR-GOV-0023): the factory reads no admin of anything it creates.
contract OpenFactory is IOpenFactory, UAAdmin {
    uint16 public constant CLASS_TOKEN = 1;
    uint16 public constant CLASS_DEX = 2;
    uint256 public constant MAX_PAGE = 100;
    uint8 public constant DEX_DOMAIN = type(uint8).max;
    /// @dev The longest notice period (review 5g-Z2 P2-4): near `2^64` every `deployTokenImplementation` would overflow
    ///      `usableFrom` and brick the catalogue.
    uint64 public constant MAX_NOTICE_PERIOD = 30 days;
    /// @dev PWR-0017: a newer release makes public wraps `min(noticePeriod, PUBLIC_NOTICE)` after its publication, the
    ///      kind's first release at once (`_checkPublicNotice`). No getter: the spec adds no view.
    uint64 private constant PUBLIC_NOTICE = 7 days;
    /// @dev The approval key's tag per deploy domain (spec §5.6 table).
    bytes32 private constant _TAG_TOKEN = keccak256("scaas.factory.release.token");
    bytes32 private constant _TAG_DEX = keccak256("scaas.factory.release.dex");
    bytes32 private constant _TAG_CLASS = keccak256("scaas.factory.release.class");
    /// @dev The most `libs` an env takes (spec §5.4, the node's decode bound; 32 until 2026-12-30:
    ///      kind 13's release filled it, 24 libraries and 8 body modules). The env is stored: two slots a library.
    uint256 internal constant MAX_LIBS = 48;
    /// @dev The selectors the directory's checks read (raw: no other contract's source in this one's, spec §13.2).
    bytes4 private constant _REGISTRY = bytes4(keccak256("registry()"));
    bytes4 private constant _CLONE_HASH = bytes4(keccak256("smartKeyCloneHash()"));
    bytes4 private constant _EXECUTOR = bytes4(keccak256("EXECUTOR()"));
    bytes4 private constant _ROUTER = bytes4(keccak256("ROUTER()"));
    bytes4 private constant _GOV_ROUTER = bytes4(keccak256("govRouter()"));
    bytes4 private constant _IMPLEMENTATION = bytes4(keccak256("IMPLEMENTATION()"));
    /// @dev The stipend of the reserve read (PWR-0005 step 2), with `OpenFactoryLib._supports`' floor rule.
    uint256 private constant _PROBE_GAS = 30_000;

    /// @dev Keyed by domain: a `TokenKind`, `DEX_DOMAIN`, or a generic `class << 16 | kind` (T70; `>= 3 << 16`, so never
    ///      a token kind or the DEX). A `uint32` key hashes as the `uint8` one did: the slots did not move.
    mapping(uint32 => mapping(uint16 => IFactoryToken.Env)) private _envs;
    mapping(uint32 => mapping(uint16 => bytes32)) private _envHash;
    mapping(uint32 => uint16) private _latestEnv;
    mapping(TokenKind => mapping(uint64 => Release)) private _releases;
    mapping(TokenKind => uint64) private _latest;
    mapping(uint64 => Release) private _dexReleases;
    uint64 private _latestDex;
    /// @dev Bit `kind` set = creation enabled; the plain kinds start on.
    uint256 private _enabled = 3;
    /// @dev The index (CTR-TOK-0027): its five maps as one struct at their former position (PWR-0018 (a)), so each keeps its
    ///      slot: `_rec` at slot 8, where the record's predecessor `_info` was (the Zether state vectors read it), then
    ///      `_wrappers`, `_byUnderlying`, `_all`, `_byCreator` at 9-12. `OpenFactoryLib` writes it through this pointer.
    OpenFactoryLib.Index private _ix;
    /// @notice This chain's values, written once by `configureChain` (chain-neutral spec §3.1); 0 until then. After the
    ///         maps, so the record stays at slot 8.
    bytes32 public chainUid;
    uint64 public noticePeriod;
    address public govRouter;
    /// @dev The generic catalogue (T70), keyed by domain `class << 16 | kind`.
    mapping(uint32 => mapping(uint64 => ClassRelease)) private _classReleases;
    mapping(uint32 => uint64) private _latestClass;
    mapping(uint32 => bool) private _classKindOn;
    mapping(uint32 => bool) private _kindListed;
    mapping(uint16 => uint16[]) private _kinds;
    uint16[] private _classes;
    /// @notice The chain's directory (spec §13.3): write-once entries, 0 until `setChainEntries` writes them; one slot each.
    address public relayFeeRouter;
    address public complianceRegistry;
    address public smartKeyAccountFactory;
    address public zetherStatements;
    /// @dev The release approvals (spec §5.6).
    mapping(bytes32 => Approval) private _approvals;
    /// @dev PWR-0017: each kind's first release ever deployed here, written once by `deployTokenImplementation` (when the
    ///      kind has no release yet) and never again; appended last of the sequential state (test/v2/layout/OpenFactory.json).
    mapping(TokenKind => uint64) private _firstVersion;
    /// @dev EIP-1153: the creator of the generic creation in progress (`creating()`).
    bytes32 private constant _CREATING = 0xfb6648c4edba346670e48ab59d9f85fccdaa57cff45f53cfe24389cb1a67d992; // keccak256("scaas.factory.creating")

    /// @param admin_ the first admin, the only constructor argument, the same native id on every chain (an EOA, or a
    ///        contract deployed deterministically with its owners in its init code: chain-neutral spec §3.4); a derived
    ///        id could act only through a router, which `configureChain` names later (spec §5.2, Q1).
    constructor(bytes32 admin_) {
        if (admin_ == bytes32(0) || uint256(admin_) >> 160 != 0) revert AdminNotNative(admin_);
        _initAdmin(admin_);
    }

    /// @dev The router whose `subject()` names the admin: this chain's `govRouter` (0 before `configureChain`, so that
    ///      call is direct only), the source `_creatorId()` reads too.
    function _adminRouter() internal view override returns (address) {
        return govRouter;
    }

    /// @dev Every creation, publish and deploy entry: nothing before `configureChain`.
    modifier configured() {
        if (chainUid == bytes32(0)) revert ChainNotConfigured();
        _;
    }

    /// @dev The deprecations and kind switches (Fable D P3-2), the deploys and `renounceAdmin` (Fable recheck-2 P3-1),
    ///      `transferAdmin`, `setChainEntries`, the env publishes and `revokeApproval` (CTR-GOV-0027): `configured` and the
    ///      caller's `chainUid_` this factory's, so a native admin's direct call is void on a sibling with the same chain
    ///      id (the approvals bind it the same way).
    modifier onChain(bytes32 chainUid_) {
        _requireOnChain(chainUid_);
        _;
    }

    function _requireOnChain(bytes32 chainUid_) private view {
        if (chainUid == bytes32(0)) revert ChainNotConfigured();
        if (chainUid_ != chainUid) revert ChainUidMismatch(chainUid, chainUid_);
    }

    // ------------------------------------------------------------------ the chain (chain-neutral spec §3.1)

    /// @notice Admin only (direct: before it there is no router), once. `chainUid_` must equal the derived word of the
    ///         genesis hash and `block.chainid` (`ChainUid.derive`, NET-ALL-0022) whenever the EVM can prove the genesis
    ///         (`BLOCKHASH(0)` within 256 blocks, else EIP-2935; no answer is nothing to compare); a reference block
    ///         `refBlock ≠ 0` must have the hash `refHash` on this chain (no answer is a mismatch), which ties the
    ///         transaction to this chain against a sibling with the same chain id (Fable P1-1); a router has the code
    ///         hash `govRouterCodeHash`, names the same `chainUid()`, a `registry()` with code and that registry's
    ///         `smartKeyCloneHash()` (spec §13.3, §13.4); router 0 with hash 0 is none.
    function configureChain(
        bytes32 chainUid_,
        uint64 noticePeriod_,
        address govRouter_,
        bytes32 govRouterCodeHash,
        uint256 refBlock,
        bytes32 refHash
    ) external onlyAdmin {
        if (chainUid != bytes32(0)) revert ChainAlreadyConfigured();
        if (chainUid_ == bytes32(0)) revert ChainUidZero();
        if (noticePeriod_ > MAX_NOTICE_PERIOD) revert NoticePeriodTooLong(noticePeriod_);
        // the genesis (derived word, NET-ALL-0022) and the reference block: `OpenFactoryLib` (the size split, owner 2026-12-02)
        OpenFactoryLib.checkChain(chainUid_, refBlock, refHash);
        // the router's code hash, chain, registry, clone hash and `factory()` (G-3): `OpenFactoryLib` (the size split)
        if (govRouter_ != address(0)) {
            OpenFactoryLib.checkRouter(govRouter_, govRouterCodeHash, chainUid_, address(this));
        } else if (govRouterCodeHash != bytes32(0)) {
            revert CodeHashMismatch(address(0), govRouterCodeHash, bytes32(0));
        }
        (chainUid, noticePeriod, govRouter) = (chainUid_, noticePeriod_, govRouter_);
        emit ChainConfigured(chainUid_, noticePeriod_, govRouter_);
    }

    // ------------------------------------------------------------------ the directory (spec §13)

    /// @notice Admin only, after `configureChain`: the write-once entries (spec §13.3; `IOpenFactory.setChainEntries`).
    function setChainEntries(ChainEntries calldata entries, bytes32 chainUid_) external onlyAdmin onChain(chainUid_) {
        address relayFeeRouter_ = entries.relayFeeRouter;
        if (relayFeeRouter_ != address(0)) {
            _entry(
                relayFeeRouter, relayFeeRouter_, entries.relayFeeRouterCodeHash, IOpenFactory.relayFeeRouter.selector
            );
            bytes4 v = IOpenFactory.relayFeeExecutor.selector;
            address x = _addr(relayFeeRouter_, _EXECUTOR, v);
            _requireCode(x, entries.relayFeeExecutorCodeHash);
            if (_addr(x, _ROUTER, v) != relayFeeRouter_) revert EntryMismatch(v);
            emit ChainEntrySet(v, x, entries.relayFeeExecutorCodeHash); // the executor's checked hash too (Fable 3r3s3t P3-10)
            relayFeeRouter = relayFeeRouter_;
        }
        address complianceRegistry_ = entries.complianceRegistry;
        if (complianceRegistry_ != address(0)) {
            bytes4 v = IOpenFactory.complianceRegistry.selector;
            _entry(complianceRegistry, complianceRegistry_, entries.complianceRegistryCodeHash, v);
            if (_addr(complianceRegistry_, _GOV_ROUTER, v) != govRouter) revert EntryMismatch(v);
            _requireChainUid(complianceRegistry_, chainUid); // GOV-1: its `transferAdmin` word is this chain's
            complianceRegistry = complianceRegistry_;
        }
        address smartKeyAccountFactory_ = entries.smartKeyAccountFactory;
        if (smartKeyAccountFactory_ != address(0)) {
            bytes4 v = IOpenFactory.smartKeyAccountFactory.selector;
            _entry(smartKeyAccountFactory, smartKeyAccountFactory_, entries.smartKeyAccountFactoryCodeHash, v);
            _requireChainUid(smartKeyAccountFactory_, chainUid);
            if (govRouter != address(0)) {
                bytes32 want = _routerCloneHash();
                bytes32 got = _cloneHash(_addr(smartKeyAccountFactory_, _IMPLEMENTATION, v));
                if (got != want) revert SmartKeyCloneHashMismatch(want, got);
            }
            smartKeyAccountFactory = smartKeyAccountFactory_;
        }
        address zetherStatements_ = entries.zetherStatements;
        if (zetherStatements_ != address(0)) {
            _entry(
                zetherStatements,
                zetherStatements_,
                entries.zetherStatementsCodeHash,
                IOpenFactory.zetherStatements.selector
            );
            zetherStatements = zetherStatements_;
        }
    }

    function directory() external view returns (Directory memory) {
        return Directory(
            uaRegistry(),
            govRouter,
            relayFeeRouter,
            relayFeeExecutor(),
            complianceRegistry,
            smartKeyAccountFactory,
            zetherStatements
        );
    }

    /// @notice The router's `registry()` (an immutable of its pinned code: one source, spec §13.4); 0 without a router.
    function uaRegistry() public view returns (address) {
        address r = govRouter;
        return r == address(0) ? address(0) : _addr(r, _REGISTRY, IOpenFactory.uaRegistry.selector);
    }

    /// @notice The written relay router's `EXECUTOR()`; 0 until written.
    function relayFeeExecutor() public view returns (address) {
        address r = relayFeeRouter;
        return r == address(0) ? address(0) : _addr(r, _EXECUTOR, IOpenFactory.relayFeeExecutor.selector);
    }

    /// @dev A write-once entry: its slot still 0 (`EntryAlreadySet`), `target`'s code the admin's hash; then its event.
    function _entry(address current, address target, bytes32 codeHash, bytes4 v) private {
        if (current != address(0)) revert EntryAlreadySet(v);
        _requireCode(target, codeHash);
        emit ChainEntrySet(v, target, codeHash);
    }

    /// @dev `target`'s code hash is `codeHash`, which pins code (not 0, not `keccak256("")`).
    function _requireCode(address target, bytes32 codeHash) private view {
        if (codeHash == bytes32(0) || codeHash == keccak256("") || target.codehash != codeHash) {
            revert CodeHashMismatch(target, codeHash, target.codehash);
        }
    }

    /// @dev `target.sel()` as one address word, else `EntryMismatch(v)` (fail closed).
    function _addr(address target, bytes4 sel, bytes4 v) private view returns (address) {
        (bool ok, uint256 w) = _word(target, sel);
        if (!ok || w >> 160 != 0) revert EntryMismatch(v);
        return address(uint160(w));
    }

    /// @dev The router's `smartKeyCloneHash()` (checked against its registry's at `configureChain`).
    function _routerCloneHash() private view returns (bytes32) {
        (bool ok, uint256 w) = _word(govRouter, _CLONE_HASH);
        if (!ok) revert EntryMismatch(IOpenFactory.govRouter.selector);
        return bytes32(w);
    }

    /// @dev The EIP-1167 clone code hash of `impl`, as the router and the UA registry hold it (`UAMetaTxBase.sol:48`).
    function _cloneHash(address impl) private pure returns (bytes32) {
        return keccak256(abi.encodePacked(hex"363d3d373d3d3d363d73", impl, hex"5af43d82803e903d91602b57fd5bf3"));
    }

    // ------------------------------------------------------------------ the admin (spec §5.2)

    /// @dev `UAAdmin.transferAdmin`'s word: after `configureChain` (Fable P2-4: a slip or a sibling's replayed direct call
    ///      cannot end an unconfigured factory, whose address is the same on every chain), this factory's `chainUid`.
    function _requireChainWord(bytes32 chainUid_) internal view override {
        _requireOnChain(chainUid_);
    }

    function renounceAdmin(bytes32 chainUid_) external onlyAdmin onChain(chainUid_) {
        _renounceAdmin();
    }

    /// @notice CTR-GOV-0026 (owner 2026-11-12): anyone; this contract holds nothing by design, so the whole balance of
    ///         `asset` (`address(0)`: the native coin) goes to `RescueLib.SCAAS_DEV_RESCUE`, `IRescuable.Rescued`.
    function rescue(address asset) external {
        RescueLib.all(asset, RescueLib.SCAAS_DEV_RESCUE);
    }

    function adminGeneration() external view returns (uint32) {
        return _adminStorage().adminGeneration;
    }

    // ------------------------------------------------------------------ release approvals (spec §5.6)

    function approveTokenRelease(
        TokenKind kind,
        uint64 version,
        uint16 envVersion,
        bytes32 initcodeHash,
        bytes32 implArgsHash,
        bytes32 chainUid_,
        address factory_,
        uint32 adminGeneration_,
        uint64 until
    ) external onlyAdmin configured {
        _approve(
            _tokenKey(kind, version, envVersion, initcodeHash, implArgsHash),
            chainUid_,
            factory_,
            adminGeneration_,
            until
        );
    }

    function approveDexRelease(
        uint64 version,
        uint16 envVersion,
        bytes32 initcodeHash,
        bytes32 implArgsHash,
        bytes32 chainUid_,
        address factory_,
        uint32 adminGeneration_,
        uint64 until
    ) external onlyAdmin configured {
        _approve(_dexKey(version, envVersion, initcodeHash, implArgsHash), chainUid_, factory_, adminGeneration_, until);
    }

    function approveRelease(
        ReleaseId calldata id,
        uint16 envVersion,
        bytes4 initSelector,
        bytes4 interfaceId,
        bytes32 initcodeHash,
        bytes32 implArgsHash,
        bytes32 chainUid_,
        address factory_,
        uint32 adminGeneration_,
        uint64 until
    ) external onlyAdmin configured {
        _approve(
            _classKey(id, envVersion, initSelector, interfaceId, initcodeHash, implArgsHash),
            chainUid_,
            factory_,
            adminGeneration_,
            until
        );
    }

    function revokeApproval(bytes32 key, bytes32 chainUid_) external onlyAdmin onChain(chainUid_) {
        if (_approvals[key].state != ApprovalState.LIVE) revert ApprovalNotRevocable(key);
        delete _approvals[key];
        emit ReleaseApprovalRevoked(key);
    }

    function approvalOf(bytes32 key) external view returns (Approval memory) {
        return _approvals[key];
    }

    /// @dev The approval's own fields are the factory's; `until` in `(now, now + 30 days]`; a live entry of the key stays,
    ///      any other is overwritten.
    function _approve(bytes32 key, bytes32 chainUid_, address factory_, uint32 generation, uint64 until) private {
        if (chainUid_ != chainUid) revert ApprovalFieldMismatch(ApprovalField.CHAIN_UID);
        if (factory_ != address(this)) revert ApprovalFieldMismatch(ApprovalField.FACTORY);
        if (generation != _adminStorage().adminGeneration) {
            revert ApprovalFieldMismatch(ApprovalField.ADMIN_GENERATION);
        }
        if (until <= block.timestamp || until > block.timestamp + MAX_NOTICE_PERIOD) revert ApprovalTooLong(until);
        Approval storage a = _approvals[key];
        if (_live(a)) revert ApprovalLive(key);
        (a.state, a.adminGeneration, a.until) = (ApprovalState.LIVE, generation, until);
        emit ReleaseApproved(key, generation, until);
    }

    function _live(Approval storage a) private view returns (bool) {
        return a.state == ApprovalState.LIVE && a.adminGeneration == _adminStorage().adminGeneration
            && block.timestamp <= a.until;
    }

    /// @dev A deploy's gate (spec §5.6 item 3): a live approval of `key` is consumed; without one, only the native admin's
    ///      own call passes (`msg.sender` alone, never a router's subject, never a 7702 designator).
    function _useApproval(bytes32 key) private {
        Approval storage a = _approvals[key];
        if (_live(a)) {
            a.state = ApprovalState.CONSUMED;
        } else if (bytes32(uint256(uint160(msg.sender))) != _adminStorage().admin || SigCheck.isDesignator(msg.sender))
        {
            revert ReleaseNotApproved(key);
        }
    }

    function _tokenKey(TokenKind kind, uint64 version, uint16 envVersion, bytes32 initcodeHash, bytes32 implArgsHash)
        private
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(_TAG_TOKEN, chainUid, address(this), kind, version, envVersion, initcodeHash, implArgsHash)
        );
    }

    function _dexKey(uint64 version, uint16 envVersion, bytes32 initcodeHash, bytes32 implArgsHash)
        private
        view
        returns (bytes32)
    {
        return keccak256(abi.encode(_TAG_DEX, chainUid, address(this), version, envVersion, initcodeHash, implArgsHash));
    }

    /// @dev `id` encodes in place, its three words (`contractClass, kind, version`).
    function _classKey(
        ReleaseId calldata id,
        uint16 envVersion,
        bytes4 initSelector,
        bytes4 interfaceId,
        bytes32 initcodeHash,
        bytes32 implArgsHash
    ) private view returns (bytes32) {
        return keccak256(
            abi.encode(
                _TAG_CLASS,
                chainUid,
                address(this),
                id,
                envVersion,
                initSelector,
                interfaceId,
                initcodeHash,
                implArgsHash
            )
        );
    }

    // ------------------------------------------------------------------ environments

    function publishTokenEnv(TokenKind kind, uint16 envVersion, bytes32 chainUid_, IFactoryToken.Env calldata env)
        external
        onlyAdmin
        onChain(chainUid_)
    {
        emit EnvPublished(uint8(kind), envVersion, _publish(uint8(kind), envVersion, env));
    }

    function publishDexEnv(uint16 envVersion, bytes32 chainUid_, IFactoryToken.Env calldata env)
        external
        onlyAdmin
        onChain(chainUid_)
    {
        emit EnvPublished(DEX_DOMAIN, envVersion, _publish(DEX_DOMAIN, envVersion, env));
    }

    function tokenEnvOf(TokenKind kind, uint16 envVersion) external view returns (IFactoryToken.Env memory) {
        return _envs[uint8(kind)][envVersion];
    }

    function dexEnvOf(uint16 envVersion) external view returns (IFactoryToken.Env memory) {
        return _envs[DEX_DOMAIN][envVersion];
    }

    function latestTokenEnvVersion(TokenKind kind) external view returns (uint16) {
        return _latestEnv[uint8(kind)];
    }

    function latestDexEnvVersion() external view returns (uint16) {
        return _latestEnv[DEX_DOMAIN];
    }

    // ------------------------------------------------------------------ releases

    function deployTokenImplementation(
        TokenKind kind,
        uint64 version,
        uint16 envVersion,
        bytes calldata initcode,
        bytes calldata implArgs,
        bytes32 chainUid_
    ) external onChain(chainUid_) returns (address implementation) {
        _useApproval(_tokenKey(kind, version, envVersion, keccak256(initcode), keccak256(implArgs)));
        if (kind == TokenKind.RETIRED_6 || kind == TokenKind.RETIRED_7) revert KindRetired(kind);
        if (version == 0) revert VersionUnknown(kind, 0);
        address existing = _releases[kind][version].implementation;
        if (existing != address(0)) revert VersionAlreadyRegistered(kind, version, existing);
        Release memory r;
        (implementation, r) = _deploy(
            uint8(kind), envVersion, keccak256(abi.encode(kind, version)), initcode, abi.encode(address(this), implArgs)
        );
        _checkToken(kind, implementation, envVersion);
        _releases[kind][version] = r;
        if (_latest[kind] == 0) _firstVersion[kind] = version;
        if (version > _latest[kind]) _latest[kind] = version;
        emit ImplementationDeployed(
            kind,
            version,
            implementation,
            r.envVersion,
            r.envHash,
            keccak256(initcode),
            implementation.codehash,
            r.usableFrom
        );
    }

    function deprecateToken(TokenKind kind, uint64 version, bytes32 chainUid_, string calldata reason)
        external
        onlyAdmin
        onChain(chainUid_)
    {
        if (_releases[kind][version].implementation == address(0)) revert VersionUnknown(kind, version);
        _releases[kind][version].deprecated = true;
        emit TokenImplementationDeprecated(kind, version, reason);
    }

    function setTokenKindEnabled(TokenKind kind, bool on, bytes32 chainUid_) external onlyAdmin onChain(chainUid_) {
        uint256 bit = 1 << uint8(kind);
        _enabled = on ? _enabled | bit : _enabled & ~bit;
        emit TokenKindEnabled(kind, on);
    }

    function tokenKindEnabled(TokenKind kind) public view returns (bool) {
        return _enabled & (1 << uint8(kind)) != 0;
    }

    function releaseOf(TokenKind kind, uint64 version) external view returns (Release memory) {
        return _releases[kind][version];
    }

    function implementationOf(TokenKind kind, uint64 version) external view returns (address) {
        return _releases[kind][version].implementation;
    }

    function isTokenDeprecated(TokenKind kind, uint64 version) external view returns (bool) {
        return _releases[kind][version].deprecated;
    }

    function latestVersion(TokenKind kind) external view returns (uint64) {
        return _latest[kind];
    }

    // ------------------------------------------------------------------ create

    function createToken(TokenKind kind, uint64 version, bytes calldata initArgs, bytes32 salt)
        external
        configured
        returns (address)
    {
        Release storage r = _releases[kind][version];
        address impl = r.implementation;
        if (impl == address(0)) revert VersionUnknown(kind, version);
        if (r.deprecated) revert VersionDeprecated(kind, version);
        if (block.timestamp < r.usableFrom) revert VersionNotYetUsable(kind, version, r.usableFrom);
        if (!tokenKindEnabled(kind)) revert KindDisabled(kind);
        return _create(kind, version, impl, r.envVersion, initArgs, salt, _creatorId());
    }

    /// @notice The clone carries the kind's latest published env (the admin's values for this chain).
    function createTokenUnregistered(TokenKind kind, address implementation, bytes calldata initArgs, bytes32 salt)
        external
        configured
        returns (address)
    {
        if (uint8(kind) >= uint8(TokenKind.NORMAL_ZETHER)) revert UnregisteredConfidentialKind(kind);
        uint16 v = _latestEnv[uint8(kind)];
        if (v == 0) revert EnvUnknown(uint8(kind), 0);
        _checkToken(kind, implementation, v);
        if (!tokenKindEnabled(kind)) revert KindDisabled(kind);
        return _create(kind, 0, implementation, v, initArgs, salt, _creatorId());
    }

    // ------------------------------------------------------------------ public wraps (CTR-TOK-0032, PWR-0003 … PWR-0007)

    /// @notice PWR-0005, in order, for d = 0, 2, 6: (1) the record at PWR-0004's address is the answer; at the first
    ///         place without one, once: (2) the kind's latest release (`VersionUnknown(kind, 0)` with none) and its reserve,
    ///         `publicWrapGas()` by staticcall with a 30,000 stipend made only with the whole stipend present
    ///         (`ProbeGasLow`), one word else `PublicWrapUnsupported`; then per place: (3) `gasleft() < reserve` stops the
    ///         call (`PublicWrapGasLow` if nothing was created yet), a later record still answered; (4) the release's
    ///         `publicWrapConfig(underlying, d)` by staticcall: one ABI `bytes` (empty: no wrap of this d), a revert with
    ///         data bubbled, anything else `PublicWrapConfigFailed`; at the first non-empty config, once: (5) deprecated,
    ///         the public notice (PWR-0017), the kind switch; (6) `_create` under the public creator id. A call that
    ///         creates nothing reverts (`PublicWrapsComplete` after the loop). Not payable; reads nothing of `initArgs`.
    function createPublicWraps(address underlying, PublicWrapKind kind)
        external
        configured
        returns (address[3] memory wraps)
    {
        TokenKind tk = kind == PublicWrapKind.ZETHER ? TokenKind.WRAPPED_ZETHER : TokenKind.WRAPPED_PQZ;
        uint64 version;
        uint256 reserve;
        bool created;
        bool stopped;
        for (uint256 i; i < 3; ++i) {
            uint8 d = uint8(i * (i + 1)); // 0, 2, 6
            bytes32 salt = keccak256(abi.encode(underlying, d));
            address a = _publicAt(tk, salt);
            if (_ix._rec[a].contractClass == CLASS_TOKEN) {
                wraps[i] = a;
                continue;
            }
            if (stopped) continue; // stopped for gas: later records only
            if (version == 0) (version, reserve) = _publicReserve(tk);
            if (gasleft() < reserve) {
                if (!created) revert PublicWrapGasLow(reserve);
                stopped = true;
                continue;
            }
            a = _publicCreate(tk, version, underlying, d, salt, !created);
            if (a != address(0)) (wraps[i], created) = (a, true);
        }
        if (!created) revert PublicWrapsComplete();
    }

    /// @dev PWR-0005 steps 4-6 for one place: the config (empty: no wrap, 0 returned); at the call's first creation
    ///      (`first`) the release's state once (step 5: deprecated, the public notice, the kind switch); the creation.
    function _publicCreate(TokenKind tk, uint64 version, address underlying, uint8 d, bytes32 salt, bool first)
        private
        returns (address)
    {
        Release storage r = _releases[tk][version];
        bytes memory initArgs = _publicConfig(tk, version, r.implementation, underlying, d);
        if (initArgs.length == 0) return address(0);
        if (first) {
            if (r.deprecated) revert VersionDeprecated(tk, version);
            _checkPublicNotice(tk, version);
            if (!tokenKindEnabled(tk)) revert KindDisabled(tk);
        }
        return _create(tk, version, r.implementation, r.envVersion, initArgs, salt, _publicCreator());
    }

    /// @notice PWR-0007: index `i` is kind 3 for `i < 3`, else 5, `d` = 0, 2, 6 by `i mod 3`; the address of PWR-0004 if
    ///         the factory's record there is a token, else 0. Six storage reads, no external call.
    function publicWraps(address underlying) external view returns (address[6] memory wraps) {
        for (uint256 i; i < 6; ++i) {
            uint256 j = i % 3;
            address a = _publicAt(
                i < 3 ? TokenKind.WRAPPED_ZETHER : TokenKind.WRAPPED_PQZ,
                keccak256(abi.encode(underlying, uint8(j * (j + 1))))
            );
            if (_ix._rec[a].contractClass == CLASS_TOKEN) wraps[i] = a;
        }
    }

    /// @dev PWR-0004: the public creator id, the factory's own address as a native id. No entry but `createPublicWraps`
    ///      creates under it: `_creatorId()` answers the caller or the router's authenticated subject, never this.
    function _publicCreator() private view returns (bytes32) {
        return bytes32(uint256(uint160(address(this))));
    }

    function _publicAt(TokenKind tk, bytes32 salt) private view returns (address) {
        return Create3.addressOf(address(this), _s(_publicCreator(), CLASS_TOKEN, uint16(tk), salt));
    }

    /// @dev PWR-0005 step 2: the kind's latest release and its `PUBLIC_WRAP_GAS` (PWR-0013), read only with the gas for the
    ///      whole stipend, so the answer is the release's and never the sender's gas (`_supports`' rule).
    function _publicReserve(TokenKind tk) private view returns (uint64 version, uint256 reserve) {
        version = _latest[tk];
        if (version == 0) revert VersionUnknown(tk, 0);
        // review Codex A-1: the cold read of the implementation and its account's cold access come before the floor
        address impl = _releases[tk][version].implementation;
        if (impl.code.length == 0) revert PublicWrapUnsupported(tk, version);
        uint256 left = gasleft();
        if (left < _PROBE_GAS * 64 / 63 + 5_000) revert ProbeGasLow(left);
        (bool ok, bytes memory ret) = impl.staticcall{gas: _PROBE_GAS}(abi.encodeWithSignature("publicWrapGas()"));
        if (!ok || ret.length != 32) revert PublicWrapUnsupported(tk, version);
        reserve = abi.decode(ret, (uint256));
    }

    /// @dev PWR-0005 step 4: one ABI `bytes` (the first word 32, `returndatasize = 64 + ⌈len / 32⌉ · 32`), a revert with
    ///      data bubbled, anything else `PublicWrapConfigFailed`.
    function _publicConfig(TokenKind tk, uint64 version, address impl, address underlying, uint8 d)
        private
        view
        returns (bytes memory)
    {
        (bool ok, bytes memory ret) =
            impl.staticcall(abi.encodeWithSignature("publicWrapConfig(address,uint8)", underlying, d));
        if (!ok && ret.length != 0) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
        if (ok && ret.length >= 64) {
            (uint256 offset, uint256 len) = abi.decode(ret, (uint256, uint256));
            if (offset == 32 && len <= ret.length && ret.length == 64 + (len + 31) / 32 * 32) {
                return abi.decode(ret, (bytes));
            }
        }
        revert PublicWrapConfigFailed(tk, version, d);
    }

    /// @notice Where `creatorId`'s creation of `(contractClass, kind)` with `salt` is, on every chain (CREATE3): neither
    ///         the version, the implementation nor the env moves it (chain-neutral spec §4.2, §4.3).
    function predictAddress(bytes32 creatorId, uint16 contractClass, uint16 kind, bytes32 salt)
        external
        view
        returns (address)
    {
        return Create3.addressOf(address(this), _s(creatorId, contractClass, kind, salt));
    }

    // ------------------------------------------------------------------ provenance

    function isToken(address token) external view returns (bool) {
        return _ix._rec[token].contractClass == CLASS_TOKEN;
    }

    function isRegisteredToken(address token) external view returns (bool) {
        OpenFactoryLib.Rec storage r = _ix._rec[token];
        return r.contractClass == CLASS_TOKEN && r.version != 0;
    }

    /// @notice A token's creator as an address: its native `creatorId`; 0 for a derived one (`infoOf`) or a non-token.
    function creatorOf(address token) external view returns (address) {
        OpenFactoryLib.Rec storage r = _ix._rec[token];
        bytes32 c = r.creatorId;
        return r.contractClass == CLASS_TOKEN && uint256(c) >> 160 == 0 ? address(uint160(uint256(c))) : address(0);
    }

    function versionOf(address token) external view returns (TokenKind kind, uint64 version) {
        OpenFactoryLib.Rec storage r = _ix._rec[token];
        if (r.contractClass == CLASS_TOKEN) return (TokenKind(r.kind), r.version);
    }

    function getWrapper(bytes32 creatorId, address underlying) external view returns (address) {
        address[] storage w = _ix._wrappers[creatorId][underlying];
        return w.length == 0 ? address(0) : w[0];
    }

    function getWrapperCount(bytes32 creatorId, address underlying) external view returns (uint256) {
        return _ix._wrappers[creatorId][underlying].length;
    }

    function getWrapperAt(bytes32 creatorId, address underlying, uint256 index) external view returns (address) {
        return _ix._wrappers[creatorId][underlying][index];
    }

    function deployCountFor(address underlying) external view returns (uint256) {
        return _ix._byUnderlying[underlying].length;
    }

    function deployedFor(address underlying, uint256 index) external view returns (address) {
        return _ix._byUnderlying[underlying][index];
    }

    // ------------------------------------------------------------------ DEX (CTR-DEX-0024)

    function deployDexImplementation(
        uint64 version,
        uint16 envVersion,
        bytes calldata initcode,
        bytes calldata implArgs,
        bytes32 chainUid_
    ) external onChain(chainUid_) returns (address implementation) {
        _useApproval(_dexKey(version, envVersion, keccak256(initcode), keccak256(implArgs)));
        if (version == 0) revert DexVersionUnknown(0);
        address existing = _dexReleases[version].implementation;
        if (existing != address(0)) revert DexVersionAlreadyRegistered(version, existing);
        Release memory r;
        (implementation, r) = _deploy(
            DEX_DOMAIN, envVersion, keccak256(abi.encode("dex", version)), initcode, abi.encode(address(this), implArgs)
        );
        OpenFactoryLib.checkDex(implementation, _envs[DEX_DOMAIN][envVersion], chainUid, govRouter);
        _dexReleases[version] = r;
        if (version > _latestDex) _latestDex = version;
        emit DexImplementationDeployed(
            version, implementation, r.envVersion, r.envHash, keccak256(initcode), implementation.codehash, r.usableFrom
        );
    }

    function dexReleaseOf(uint64 version) external view returns (Release memory) {
        return _dexReleases[version];
    }

    function dexImplementationOf(uint64 version) external view returns (address) {
        return _dexReleases[version].implementation;
    }

    function deprecateDex(uint64 version, bytes32 chainUid_, string calldata reason)
        external
        onlyAdmin
        onChain(chainUid_)
    {
        if (_dexReleases[version].implementation == address(0)) revert DexVersionUnknown(version);
        _dexReleases[version].deprecated = true;
        emit DexImplementationDeprecated(version, reason);
    }

    function isDexDeprecated(uint64 version) external view returns (bool) {
        return _dexReleases[version].deprecated;
    }

    function latestDexVersion() external view returns (uint64) {
        return _latestDex;
    }

    function createDex(uint64 version, bytes calldata initArgs, bytes32 salt)
        external
        configured
        returns (address dex)
    {
        Release storage r = _dexReleases[version];
        address impl = r.implementation;
        if (impl == address(0)) revert DexVersionUnknown(version);
        if (r.deprecated) revert DexVersionDeprecated(version);
        if (block.timestamp < r.usableFrom) revert DexVersionNotYetUsable(version, r.usableFrom);
        bytes32 creatorId = _creatorId();
        // the clone and its record, before its code runs (G-1): `OpenFactoryLib` (PWR-0018 (a))
        dex = OpenFactoryLib.instance(
            _ix,
            _envs[DEX_DOMAIN][r.envVersion],
            OpenFactoryLib.Spec(creatorId, CLASS_DEX, 0, version, salt, impl, chainUid, govRouter)
        );
        ISCaaSDex(dex).initialize(creatorId, version, initArgs);
        _requireChainUid(dex, chainUid);
        emit DexCreated(dex, creatorId, version, impl);
    }

    function isDex(address dex) external view returns (bool) {
        return _ix._rec[dex].contractClass == CLASS_DEX;
    }

    function dexVersionOf(address dex) external view returns (uint64) {
        OpenFactoryLib.Rec storage r = _ix._rec[dex];
        return r.contractClass == CLASS_DEX ? r.version : 0;
    }

    // ------------------------------------------------------------------ the generic catalogue (index spec §8, CTR-TOK-0028)

    function publishClassEnv(
        uint16 contractClass,
        uint16 kind,
        uint16 envVersion,
        bytes32 chainUid_,
        IFactoryToken.Env calldata env
    ) external onlyAdmin onChain(chainUid_) {
        uint32 d = _domain(contractClass, kind);
        bytes32 h = _publish(d, envVersion, env);
        emit ClassEnvPublished(contractClass, kind, envVersion, h);
    }

    function classEnvOf(uint16 contractClass, uint16 kind, uint16 envVersion)
        external
        view
        returns (IFactoryToken.Env memory)
    {
        return _envs[_domainOf(contractClass, kind)][envVersion];
    }

    function latestClassEnvVersion(uint16 contractClass, uint16 kind) external view returns (uint16) {
        return _latestEnv[_domainOf(contractClass, kind)];
    }

    function deployImplementation(
        ReleaseId calldata id,
        uint16 envVersion,
        bytes4 initSelector,
        bytes4 interfaceId,
        bytes calldata initcode,
        bytes calldata implArgs,
        bytes32 chainUid_
    ) external onChain(chainUid_) returns (address implementation) {
        _useApproval(_classKey(id, envVersion, initSelector, interfaceId, keccak256(initcode), keccak256(implArgs)));
        uint32 d = _domain(id.contractClass, id.kind);
        if (id.version == 0) revert ReleaseUnknown(id.contractClass, id.kind, 0);
        address existing = _classReleases[d][id.version].implementation;
        if (existing != address(0)) revert ReleaseAlreadyRegistered(id.contractClass, id.kind, id.version, existing);
        if (initSelector == bytes4(0)) revert InitSelectorZero();
        Release memory r = _newRelease(d, id, envVersion, interfaceId, initcode, implArgs);
        _register(d, id, r, initSelector, interfaceId, keccak256(initcode));
        return r.implementation;
    }

    /// @dev The generic release `id`: `CREATE2` of `initcode ‖ abi.encode(id, factory, implArgs)` under the salt
    ///      `keccak256(abi.encode("release", id))`, then its checks and its body modules (`OpenFactoryLib.checkRelease`;
    ///      CTR-TOK-0030: every class's release, owner 2026-11-10).
    function _newRelease(
        uint32 d,
        ReleaseId calldata id,
        uint16 envVersion,
        bytes4 interfaceId,
        bytes calldata initcode,
        bytes calldata implArgs
    ) private returns (Release memory r) {
        {
            bytes memory args = abi.encode(id, address(this), implArgs);
            (, r) = _deploy(d, envVersion, keccak256(abi.encode("release", id)), initcode, args);
        }
        OpenFactoryLib.checkRelease(id, r.implementation, interfaceId, _envs[d][envVersion], chainUid, govRouter);
    }

    /// @dev A checked generic release into the catalogue: its row, the latest version, the class and kind lists.
    function _register(
        uint32 d,
        ReleaseId calldata id,
        Release memory r,
        bytes4 initSelector,
        bytes4 interfaceId,
        bytes32 initcodeHash
    ) private {
        _classReleases[d][id.version] = ClassRelease(
            r.implementation, r.envVersion, r.envHash, r.usableFrom, false, initSelector, interfaceId
        );
        if (id.version > _latestClass[d]) _latestClass[d] = id.version;
        if (_kinds[id.contractClass].length == 0) _classes.push(id.contractClass);
        if (!_kindListed[d]) {
            _kindListed[d] = true;
            _kinds[id.contractClass].push(id.kind);
        }
        emit ReleaseDeployed(
            id.contractClass,
            id.kind,
            id.version,
            r.implementation,
            r.envVersion,
            r.envHash,
            initcodeHash,
            r.implementation.codehash,
            initSelector,
            interfaceId,
            r.usableFrom
        );
    }

    function deprecateRelease(ReleaseId calldata id, bytes32 chainUid_, string calldata reason)
        external
        onlyAdmin
        onChain(chainUid_)
    {
        ClassRelease storage r = _classReleases[_domain(id.contractClass, id.kind)][id.version];
        if (r.implementation == address(0)) revert ReleaseUnknown(id.contractClass, id.kind, id.version);
        r.deprecated = true;
        emit ReleaseDeprecated(id.contractClass, id.kind, id.version, reason);
    }

    function setClassKindEnabled(uint16 contractClass, uint16 kind, bool on, bytes32 chainUid_)
        external
        onlyAdmin
        onChain(chainUid_)
    {
        _classKindOn[_domain(contractClass, kind)] = on;
        emit ClassKindEnabled(contractClass, kind, on);
    }

    function classReleaseOf(ReleaseId calldata id) external view returns (ClassRelease memory) {
        return _classReleases[_domainOf(id.contractClass, id.kind)][id.version];
    }

    function latestClassVersion(uint16 contractClass, uint16 kind) external view returns (uint64) {
        return _latestClass[_domainOf(contractClass, kind)];
    }

    function classKindEnabled(uint16 contractClass, uint16 kind) external view returns (bool) {
        return _classKindOn[_domainOf(contractClass, kind)];
    }

    function classes() external view returns (uint16[] memory) {
        return _classes;
    }

    function kindsOf(uint16 contractClass) external view returns (uint16[] memory) {
        return _kinds[contractClass];
    }

    function createInstance(ReleaseId calldata id, bytes32 salt, bytes calldata initCall)
        external
        configured
        returns (address instance)
    {
        (address impl, IFactoryToken.Env storage e) = _usableRelease(id, initCall);
        bytes32 creatorId = _creatorId();
        // the clone and its record, before its code runs (G-1): `OpenFactoryLib` (PWR-0018 (a))
        instance = OpenFactoryLib.instance(
            _ix,
            e,
            OpenFactoryLib.Spec(creatorId, id.contractClass, id.kind, id.version, salt, impl, chainUid, govRouter)
        );
        _initInstance(instance, creatorId, initCall);
        _recordInstance(instance, creatorId, id, impl);
    }

    /// @dev Steps 1-2 of index spec §8.4: the release exists, is not deprecated, is usable, its `(class, kind)` on; the
    ///      call is its catalogued initializer.
    function _usableRelease(ReleaseId calldata id, bytes calldata initCall)
        private
        view
        returns (address impl, IFactoryToken.Env storage e)
    {
        uint32 d = _domain(id.contractClass, id.kind);
        ClassRelease storage r = _classReleases[d][id.version];
        impl = r.implementation;
        if (impl == address(0)) revert ReleaseUnknown(id.contractClass, id.kind, id.version);
        if (r.deprecated) revert ReleaseIsDeprecated(id.contractClass, id.kind, id.version);
        if (block.timestamp < r.usableFrom) {
            revert ReleaseNotYetUsable(id.contractClass, id.kind, id.version, r.usableFrom);
        }
        if (!_classKindOn[d]) revert ClassKindDisabled(id.contractClass, id.kind);
        bytes4 sel = r.initSelector;
        bytes4 got = initCall.length < 4 ? bytes4(0) : bytes4(initCall[:4]);
        if (got != sel || initCall.length < 4) revert InitSelectorMismatch(sel, got);
        e = _envs[d][r.envVersion];
    }

    /// @dev Step 4: `initCall` to the fresh clone, value 0, with `creating()` the creator for its duration (EIP-1153; the
    ///      previous value restored: a nested creation sees its own creator, then the outer one again); a revert bubbled.
    function _initInstance(address instance, bytes32 creatorId, bytes calldata initCall) private {
        bytes32 prev;
        assembly ("memory-safe") {
            prev := tload(_CREATING)
            tstore(_CREATING, creatorId)
        }
        (bool ok, bytes memory ret) = instance.call(initCall);
        assembly ("memory-safe") {
            tstore(_CREATING, prev)
        }
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
    }

    /// @dev Steps 5-6: the clone's `factoryInfo()` names this factory, this chain, the release and `initialized`; then
    ///      `InstanceCreated` (the record was written before the initializer, CTR-GOV-0033 G-1).
    function _recordInstance(address instance, bytes32 creatorId, ReleaseId calldata id, address impl) private {
        (bool got, FactoryInfo memory fi) = _factoryInfo(instance);
        if (
            !got || !fi.initialized || fi.factory != address(this) || fi.contractClass != id.contractClass
                || fi.kind != id.kind || fi.version != id.version
        ) revert InstanceInfoMismatch(instance);
        if (fi.chainUid != chainUid) revert ChainUidMismatch(chainUid, fi.chainUid);
        emit InstanceCreated(instance, creatorId, id.contractClass, id.kind, id.version, impl);
    }

    function creating() external view returns (bytes32 c) {
        assembly ("memory-safe") {
            c := tload(_CREATING)
        }
    }

    // ------------------------------------------------------------------ the index (CTR-TOK-0027)

    function infoOf(address c) external view returns (Created memory) {
        return _created(c);
    }

    function contractsPage(uint16 contractClass, uint256 from, uint256 n)
        external
        view
        returns (Created[] memory, uint256)
    {
        return _page(_ix._all[_known(contractClass)], from, n);
    }

    function contractsOfCreator(bytes32 creatorId, uint16 contractClass, uint256 from, uint256 n)
        external
        view
        returns (Created[] memory, uint256)
    {
        return _page(_ix._byCreator[creatorId][_known(contractClass)], from, n);
    }

    // ------------------------------------------------------------------ internal

    function _publish(uint32 domain, uint16 envVersion, IFactoryToken.Env calldata env)
        private
        returns (bytes32 envHash)
    {
        if (envVersion == 0) revert EnvUnknown(domain, 0);
        if (_envHash[domain][envVersion] != bytes32(0)) revert EnvAlreadyPublished(domain, envVersion);
        if (
            env.libs.length != env.libCodeHashes.length || env.libs.length > MAX_LIBS
                || env.deps.length > ChainEnvCode.MAX_DEPS || env.params.length > ChainEnvCode.MAX_PARAMS
        ) revert EnvInvalid();
        // An empty pin (0: no account; keccak256(""): no code) checks nothing (review 5g-Z2 P2-1).
        for (uint256 i; i < env.libCodeHashes.length; ++i) {
            bytes32 h = env.libCodeHashes[i];
            if (h == bytes32(0) || h == keccak256("")) revert EnvInvalid();
        }
        // the registry names this chain (once per env; it was `initialize`'s check per creation, Fable P3-1); with a router,
        // the env names its registry and its `SmartKeyAccount` implementation, or none (spec §13.4)
        if (govRouter != address(0)) {
            address reg = uaRegistry();
            // spec 2026-11-19-registry-verify-only-kinds §10 (CTR-UA-0067): or a later generation of the router's registry's line
            if (env.registry != address(0) && env.registry != reg && !_lineReaches(env.registry, reg)) {
                revert EnvRegistryMismatch(reg, env.registry);
            }
            address ska = env.smartKeyAccountImpl;
            if (ska != address(0)) {
                bytes32 want = _routerCloneHash();
                if (_cloneHash(ska) != want) revert EnvSmartKeyAccountMismatch(want, ska);
            }
        }
        if (env.registry != address(0)) _requireChainUid(env.registry, chainUid);
        _envs[domain][envVersion] = env;
        envHash = keccak256(abi.encode(env));
        _envHash[domain][envVersion] = envHash;
        if (envVersion > _latestEnv[domain]) _latestEnv[domain] = envVersion;
    }

    /// @dev The domain's env `v` (named by the deploy's caller, bound by its approval): every linked library's code hash, then `CREATE2` of
    ///      `initcode ‖ args` (chain-neutral: no env in it); a constructor's revert is bubbled, an empty failure is
    ///      `DeployFailed`.
    function _deploy(uint32 domain, uint16 v, bytes32 salt, bytes calldata initcode, bytes memory args)
        private
        returns (address at, Release memory r)
    {
        if (_envHash[domain][v] == bytes32(0)) revert EnvUnknown(domain, v);
        IFactoryToken.Env storage env = _envs[domain][v];
        for (uint256 i; i < env.libs.length; ++i) {
            bytes32 got = env.libs[i].codehash;
            if (got != env.libCodeHashes[i]) revert LibraryCodeHashMismatch(env.libs[i], env.libCodeHashes[i], got);
        }
        bytes memory code = bytes.concat(initcode, args);
        assembly ("memory-safe") {
            at := create2(0, add(code, 32), mload(code), salt)
            if iszero(at) {
                if returndatasize() {
                    let m := mload(0x40)
                    returndatacopy(m, 0, returndatasize())
                    revert(m, returndatasize())
                }
            }
        }
        if (at == address(0)) revert DeployFailed();
        r = Release(at, v, _envHash[domain][v], uint64(block.timestamp) + noticePeriod, false);
    }

    /// @dev `target.chainUid()` is `expected` (`ChainUidMismatch`, `got` 0 when it does not answer one word).
    function _requireChainUid(address target, bytes32 expected) private view {
        (bool ok, uint256 got) = _word(target, bytes4(keccak256("chainUid()")));
        if (!ok || bytes32(got) != expected) revert ChainUidMismatch(expected, ok ? bytes32(got) : bytes32(0));
    }

    /// @dev PWR-0017, the public notice of `createPublicWraps` (its only caller; `createToken` keeps `usableFrom`): the
    ///      kind's first release at once, a newer one at `min(usableFrom, publication + PUBLIC_NOTICE)`, the publication
    ///      being `usableFrom - noticePeriod` (the deploy's block time: `noticePeriod` is written once, by `configureChain`).
    ///      `version` is the kind's latest, known to exist.
    function _checkPublicNotice(TokenKind kind, uint64 version) internal view {
        if (version == _firstVersion[kind]) return;
        uint64 usableFrom = _releases[kind][version].usableFrom;
        uint64 publicFrom = usableFrom - noticePeriod + PUBLIC_NOTICE;
        if (usableFrom < publicFrom) publicFrom = usableFrom;
        if (block.timestamp < publicFrom) revert VersionNotYetUsable(kind, version, publicFrom);
    }

    /// @dev The creator's UA id (S3): the direct caller, `pad(msg.sender)`; from the chain's router (its one-time
    ///      `govRouter`; chain-neutral spec §4.4, plan T76), the UA it authenticated for this call, `subject()`, read once
    ///      at entry (0 refused): a native id is `pad(addr)`, the value of its direct call. A nested creation inside an
    ///      `initialize` is called by the instance: `pad(instance)`.
    function _creatorId() private view returns (bytes32 c) {
        address r = govRouter;
        if (r == address(0) || msg.sender != r) return bytes32(uint256(uint160(msg.sender)));
        c = IGovernanceRouter(r).subject();
        if (c == bytes32(0)) revert RouterSubjectZero();
    }

    function _s(bytes32 creatorId, uint16 contractClass, uint16 kind, bytes32 salt) private pure returns (bytes32) {
        return keccak256(abi.encode(creatorId, contractClass, kind, salt));
    }

    function _created(address c) private view returns (Created memory x) {
        OpenFactoryLib.Rec storage r = _ix._rec[c];
        if (r.contractClass == 0) return x;
        return Created(c, r.creatorId, r.contractClass, r.kind, r.version, r.createdBlock, r.createdAt);
    }

    /// @dev `contractClass` if this factory makes it (the token and DEX classes; a generic class once it has a release),
    ///      else `ClassUnknown`.
    function _known(uint16 contractClass) private view returns (uint16) {
        if (contractClass != CLASS_TOKEN && contractClass != CLASS_DEX && _kinds[contractClass].length == 0) {
            revert ClassUnknown(contractClass);
        }
        return contractClass;
    }

    /// @dev The env and release domain of a generic `(class, kind)`; the token and DEX classes and 0 are reserved.
    function _domain(uint16 contractClass, uint16 kind) private pure returns (uint32) {
        if (contractClass <= CLASS_DEX) revert ClassReserved(contractClass);
        return uint32(contractClass) << 16 | kind;
    }

    /// @dev The same key for the views, without the refusal (a reserved class reads empty).
    function _domainOf(uint16 contractClass, uint16 kind) private pure returns (uint32) {
        return uint32(contractClass) << 16 | kind;
    }

    /// @dev `factoryInfo()` by staticcall: exactly six words, else `ok` false.
    function _factoryInfo(address target) private view returns (bool ok, FactoryInfo memory fi) {
        bytes memory ret;
        (ok, ret) = target.staticcall(abi.encodeWithSelector(bytes4(keccak256("factoryInfo()"))));
        ok = ok && ret.length == 192;
        if (ok) fi = abi.decode(ret, (FactoryInfo));
    }

    function _page(address[] storage l, uint256 from, uint256 n)
        private
        view
        returns (Created[] memory page, uint256 total)
    {
        if (n > MAX_PAGE) revert PageTooLarge(n);
        total = l.length;
        uint256 m = from >= total ? 0 : total - from;
        if (m > n) m = n;
        page = new Created[](m);
        for (uint256 i; i < m; ++i) {
            page[i] = _created(l[from + i]);
        }
    }

    /// @dev `IUARegistry(r).lineReaches(root)`: exactly one word 1 (a non-registry answers anything else: false).
    function _lineReaches(address r, address root) private view returns (bool) {
        (bool ok, bytes memory ret) = r.staticcall(abi.encodeWithSelector(IUARegistry.lineReaches.selector, root));
        return ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
    }

    function _word(address target, bytes4 sel) private view returns (bool ok, uint256 w) {
        bytes memory ret;
        (ok, ret) = target.staticcall(abi.encodeWithSelector(sel));
        ok = ok && ret.length == 32;
        if (ok) w = abi.decode(ret, (uint256));
    }

    /// @dev A token release or an unregistered implementation on env `v` of `kind` (`OpenFactoryLib.checkToken`, PWR-0018 (b)):
    ///      code, `kind()`, `factory()`, `validateEnv`, then its body modules (CTR-TOK-0030).
    function _checkToken(TokenKind kind, address implementation, uint16 v) private view {
        OpenFactoryLib.checkToken(kind, implementation, _envs[uint8(kind)][v], chainUid, govRouter);
    }

    /// @dev A token creation, after the caller's release checks and kind switch: `OpenFactoryLib.createToken` (PWR-0018 (a))
    ///      makes the CREATE3 clone with its env, its record (before any of its code runs: CTR-GOV-0033 G-1), `initialize`
    ///      with `initArgs`, the `chainUid()` post-check, the leg index and `TokenCreated`, from this factory's address.
    function _create(
        TokenKind kind,
        uint64 version,
        address impl,
        uint16 envVersion,
        bytes memory initArgs,
        bytes32 salt,
        bytes32 creatorId
    ) private returns (address) {
        return OpenFactoryLib.createToken(
            _ix,
            _envs[uint8(kind)][envVersion],
            OpenFactoryLib.Spec(creatorId, CLASS_TOKEN, uint16(kind), version, salt, impl, chainUid, govRouter),
            initArgs
        );
    }
}
