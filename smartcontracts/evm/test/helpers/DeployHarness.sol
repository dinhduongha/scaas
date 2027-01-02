// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {DeployBase} from "../../script/DeployBase.sol";
import {UAPrecompileProbe} from "../../script/UAPrecompileProbe.sol";
import {OpenFactory} from "../../src/factory/OpenFactory.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {ChainUid} from "../../src/common/ChainUid.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";

/// The deploy steps without the RPC parts (`_setup`, the `eth_call` probe): the salt, `chain_uid`, `DEPLOY_ZETHER` and
/// the profile set directly; the precompile probe runs in this EVM (or its verdict is forced).
contract DeployHarness is DeployBase {
    bool internal forced;
    bool internal forcedBls;
    bool internal forcedBnG2;
    bool internal forcedPqz;
    uint256 internal gateLimit;
    uint256 internal codeLimit;
    uint8 internal gate; // 0 = `RELEASE_GAS_GATE` (env, or its default), 1 = testnet, 2 = public

    constructor() {
        (mldsaPrecompile, fndsaPrecompile) = (true, true); // the two flags' default, `on` (`_setup` does not run here)
        txGasCap = 1 << 24; // `TX_GAS_CAP` (owner X1): a test chain under EIP-7825 (`setTxGasCap` for another)
    }

    address internal poolSet;
    uint256 internal bothMax = 4;

    /// zether-pool L2 Task 31: a pool verifier set made by the test (a test-key set) in place of the release set.
    function setPoolSet(address set) external {
        poolSet = set;
    }

    function _poolVerifierSet() internal override returns (address) {
        return poolSet == address(0) ? super._poolVerifierSet() : poolSet;
    }

    function poolGasFitRows() external pure returns (string[] memory) {
        return _poolGasFitRows();
    }

    function poolReleaseKeyDigests() external pure returns (bytes memory) {
        return POOL_RELEASE_KEY_DIGESTS;
    }

    /// `_checkGasRowsFit` over `table` (a JSON text), at this harness's `TX_GAS_CAP` and block gas limit.
    function checkGasRowsFit(string calldata table, string[] calldata rows) external view {
        _checkGasRowsFit(table, rows);
    }

    bool internal newerBook;

    /// Stands in for an existing book of the next generation (`deployments/<key>-ua-gen<n + 1>.json`; no files in a test).
    function setNewerBook(bool on) external {
        newerBook = on;
    }

    function _newerGenBook(uint256) internal view override returns (bool) {
        return newerBook;
    }

    string internal runtimeProfile;

    /// Stands in for the run-time test profile (`PQ_TEST_PROFILE_JSON`; the process env is shared by parallel tests): a JSON
    /// row keyed by `chainId` and `genesisHash`, taken by `DeployBase._chainProfile` under its key rule only.
    function setRuntimeProfile(string calldata j) external {
        runtimeProfile = j;
    }

    function _runtimeProfile() internal view override returns (string memory) {
        return runtimeProfile;
    }

    mapping(address => bool) internal noCode;
    string internal pathFlags;

    /// pq-kind-path KP-21: `DeployBase._pqCodeAt` answers "no code" at `a` (a stand-in etched there, as a precompile has
    /// none); every other address through the production read.
    function setNoCode(address a) external {
        noCode[a] = true;
    }

    function _pqCodeAt(address a) internal view override returns (bool) {
        return !noCode[a] && super._pqCodeAt(a);
    }

    /// KP-7: the flag variables this run sets (`DeployBase._pqPathFlagsSet`; the process env is shared by parallel tests).
    function setPathFlags(string calldata set) external {
        pathFlags = set;
    }

    function _pqPathFlagsSet() internal view override returns (string memory) {
        return pathFlags;
    }

    /// `DeployBase._pqPaths` over this harness's profile on the chain of `uid_`, and the kind names it reads.
    function pqPaths(bytes32 uid_) external returns (bool declared, bool[5] memory pre, address[5] memory at) {
        uid = uid_;
        return _pqPaths();
    }

    function pqKindNames(uint256 j) external pure returns (string memory name, string memory software) {
        return (_pqName(j), _pqSoftware(j));
    }

    function pqCodeAt(address a) external view returns (bool) {
        return super._pqCodeAt(a);
    }

    function isTestChain(uint256 c) external pure returns (bool) {
        return _isTestChain(c);
    }

    mapping(uint256 => uint64) internal pqCap;

    /// Stands in for a lowered precompile-path cap of PQ kind `j` (`DeployBase._pqKinds`' order; 0: the build's).
    function setPqCap(uint256 j, uint64 cap) external {
        pqCap[j] = cap;
    }

    function _pqPrecompileCap(uint256 j) internal view override returns (uint64) {
        return pqCap[j] != 0 ? pqCap[j] : super._pqPrecompileCap(j);
    }

    /// `DeployBase._pqWrapper`: the CREATE2 address of kind `j`'s wrapper on candidate `c` at cap `cap` with the deploy's
    /// salt (`deploy` and `deployRegistry` set it), and its init code.
    function pqWrapper(uint256 j, address c, uint64 cap) external returns (address w, bytes memory init) {
        bytes32 s = salt;
        salt = keccak256("scaas.deploy.v1");
        (w, init) = (_pqWrapper(j, c, cap), _pqWrapperInit(j, c, cap));
        salt = s;
    }

    function pqProbeRows(uint256 j) external view returns (bytes memory valid, bytes memory invalid) {
        return _pqProbeRows(j);
    }

    function pqPrecompileCap(uint256 j) external view returns (uint64) {
        return _pqPrecompileCap(j);
    }

    function onOff(string calldata name, string calldata value) external pure returns (bool) {
        return _onOff(name, value);
    }

    /// `MLDSA_PRECOMPILE` and `FNDSA_PRECOMPILE` for the next deploy (the process env is shared by parallel tests).
    function setFlags(bool ml, bool fn) external {
        (mldsaPrecompile, fndsaPrecompile) = (ml, fn);
    }

    /// Stands in for `TX_GAS_CAP` (the process env is shared by parallel tests).
    function setTxGasCap(uint64 cap) external {
        txGasCap = cap;
    }

    /// `_setup`'s read of `TX_GAS_CAP` (owner X1: required, no default).
    function txGasCapEnv() external view returns (uint64) {
        return _txGasCapEnv();
    }

    function force(bool bls12381, bool bn254G2) external {
        (forced, forcedBls, forcedBnG2) = (true, bls12381, bn254G2);
    }

    /// Stands in for `block.gaslimit` at the deploy gate (no cheatcode sets it); 0 = the chain's own.
    function limitBlockGas(uint256 limit) external {
        gateLimit = limit;
    }

    /// Stands in for `CHAIN_CODE_LIMIT` (the process env is shared by parallel tests); 0 = the env, or its default.
    function limitCode(uint256 limit) external {
        codeLimit = limit;
    }

    function chainCodeLimit() external view returns (uint256) {
        return _chainCodeLimit();
    }

    /// Stands in for `RELEASE_GAS_GATE` (the process env is shared by parallel tests): 1 = `testnet`, 2 = `public`, 0 = the env.
    function setGate(uint8 g) external {
        gate = g;
    }

    function publicGate() external view returns (bool) {
        return _publicGate();
    }

    /// The public gate's figures of release `name` (`[regular, state]`; 0 when the testnet gate ran).
    function measured(string calldata name) external view returns (uint256 regular, uint256 state) {
        return (releaseGas[name][0], releaseGas[name][1]);
    }

    function checkMeasured(string calldata name, uint256 regular, uint256 state, uint256 limit) external view {
        _checkMeasuredGas(name, regular, state, limit);
    }

    /// `DEPLOY_WRAPPED` for the next `deploy`.
    function setWrapped(bool w) external {
        deployWrapped = w;
    }

    /// `DEPLOY_REGULATED` for the next `deploy`.
    function setRegulated(bool r) external {
        deployRegulated = r;
    }

    /// `DEPLOY_PQCHAT` for the next `deploy` (plan 3c T92).
    function setPqChat(bool on) external {
        deployPqChat = on;
    }

    /// `DEPLOY_PQVAULT` for the next `deploy` (PqVault plan V7).
    function setPqVault(bool on) external {
        deployPqVault = on;
    }

    /// `NOTICE_PERIOD` for the next `deploy` (0: a release is usable at once).
    function setNotice(uint64 n) external {
        noticePeriod = n;
    }

    /// `COMPLIANCE_ADMIN` for the next `deploy` (plan T33).
    function setComplianceAdmin(address a) external {
        complianceAdmin = bytes32(uint256(uint160(a)));
    }

    function setComplianceAdminId(bytes32 a) external {
        complianceAdmin = a;
    }

    function setFactoryAdminNext(bytes32 n) external {
        factoryAdminNext = n;
    }

    function setAccountFactory(address a) external {
        accountFactory = a;
    }

    string internal tablePath;

    /// A `chain-uids.json` fixture in place of the table (NET-ALL-0025 tests).
    function setTable(string calldata p) external {
        tablePath = p;
    }

    function _bookTable() internal view override returns (string memory) {
        return bytes(tablePath).length != 0 ? tablePath : super._bookTable();
    }

    function deploy(bytes32 uid_, bool zether, address ska) external returns (OpenFactory f, string memory json) {
        return deploy(uid_, zether, ska, false);
    }

    function deploy(bytes32 uid_, bool zether, address ska, bool hedera)
        public
        returns (OpenFactory f, string memory json)
    {
        // the chain of the fixed word uid_ (no genesis preimage, NET-ALL-0022): no answer for block 0, by BLOCKHASH(0) or by
        // EIP-2935 (forge's history contract), so configureChain takes the word (chain-uid-derived spec §4)
        return _deployOn(uid_, bytes32(0), zether, ska, hedera);
    }

    /// A full deploy on a chain that proves its genesis `genesis_` (BLOCKHASH(0) and EIP-2935): the word is
    /// `ChainUid.derive(genesis_, block.chainid)`, which `configureChain` checks (chain-uid-derived plan T2).
    function deployOnGenesis(bytes32 genesis_, bool zether, address ska)
        external
        returns (OpenFactory f, string memory json)
    {
        return _deployOn(ChainUid.derive(genesis_, block.chainid), genesis_, zether, ska, false);
    }

    /// `deployOnGenesis` on a Hedera chain (its 10.5 M verify budget).
    function deployOnGenesisHedera(bytes32 genesis_, address ska) external returns (OpenFactory f, string memory json) {
        return _deployOn(ChainUid.derive(genesis_, block.chainid), genesis_, false, ska, true);
    }

    function _deployOn(bytes32 uid_, bytes32 genesis_, bool zether, address ska, bool hedera)
        internal
        returns (OpenFactory f, string memory json)
    {
        salt = keccak256("scaas.deploy.v1");
        uid = uid_;
        if (block.number >= 1 && block.number <= 256) vm.setBlockhash(0, genesis_);
        address history = 0x0000F90827F1C53a10cb7A02335B175320002935;
        if (history.code.length != 0) vm.store(history, bytes32(0), genesis_);
        deployZether = zether;
        f = _deployTokenFactory(address(this), true, ska, hedera);
        json = vm.serializeBytes32("deploy", "chain_uid", uid);
    }

    /// `_publicWrapsNone`, the deploy's self-check of PWR-0016, on any factory address.
    function publicWrapsNone(OpenFactory f) external view {
        _publicWrapsNone(f);
    }

    /// `_requireWrapHooks` as a `forge script` runs it: inside a broadcast of `sender` (public wraps B7: the
    /// snapshot's deploy must come from `sender`, not from this contract).
    function requireWrapHooksAs(
        address sender,
        OpenFactory f,
        IOpenFactory.TokenKind kind,
        bytes calldata code,
        bytes calldata implArgs
    ) external {
        vm.startBroadcast(sender);
        _requireWrapHooks(f, kind, 1, code, implArgs);
        vm.stopBroadcast();
    }

    /// `_release` as a `forge script` runs it, inside a broadcast of `sender` (review D-2 / Codex G-7: the hook check is
    /// reached through the release itself, not called alone).
    function releaseAs(
        address sender,
        OpenFactory f,
        IOpenFactory.TokenKind kind,
        string calldata name,
        bytes calldata code,
        bytes calldata implArgs
    ) external returns (address at) {
        vm.startBroadcast(sender);
        at = _release(f, kind, name, code, implArgs);
        vm.stopBroadcast();
    }

    /// `_deployPqChat` alone on the chain of `uid_` (no factory: the gate runs before any call to it).
    function deployPqChatOnly(bytes32 uid_) external {
        uid = uid_;
        _deployPqChat(OpenFactory(address(0)), address(0));
    }

    /// `_deployPqVault` alone on the chain of `uid_` (no factory: the gate runs before any call to it).
    function deployPqVaultOnly(bytes32 uid_) external {
        uid = uid_;
        _deployPqVault(OpenFactory(address(0)), address(0));
    }

    /// The gen-1 registry alone (`_deployUARegistry`, not Hedera, no account implementation) on the chain of `uid_`.
    function deployRegistry(bytes32 uid_) external returns (address) {
        (salt, uid) = (keccak256("scaas.deploy.v1"), uid_);
        return address(_deployUARegistry(address(0), false));
    }

    /// The later-generation mode (`_deployUARegistryGen`) over `book` (a JSON string): generation n + 1 and the JSON. No env here:
    /// `TX_GAS_CAP` unset (`txGasCap` 0, the book's value taken), the salt and `chain_uid` as `deploy` sets them.
    function deployGen(bytes32 uid_, address ska, string calldata book)
        external
        returns (address reg, string memory json)
    {
        (salt, uid, txGasCap) = (keccak256("scaas.deploy.v1"), uid_, 0);
        reg = address(_deployUARegistryGen(book, ska));
        json = vm.serializeBytes32("deploy", "chain_uid", uid);
    }

    function gasNeed(string calldata name) external view returns (uint256) {
        return _releaseGasNeed(name);
    }

    /// `RELEASES_JSON` / `RELEASES_WRITE` for the next `deploy` (chain-neutral spec §6.2, plan T73); `writeReleases` as
    /// `run()` ends.
    function setReleases(string calldata path, bool write) external {
        (releasesPath, releasesWrite) = (path, write);
    }

    /// The release list's rows of the last `deploy` (`DeployBase.releasesJson`).
    function releases() external view returns (string memory) {
        return releasesJson;
    }

    function writeReleases() external {
        _writeReleases();
    }

    /// NET-EVM-0013: a test chain is not in `chain-uids.json`; its books' name stands for `DEPLOY_NAME` (no env in a test).
    function _deployName() internal pure override returns (string memory) {
        return "local-testnet";
    }

    function checkGas(string calldata name, uint256 limit) external view {
        _checkReleaseGas(name, limit);
    }

    function requireGas(string calldata name) external view {
        _requireReleaseGas(name);
    }

    function noticeFor(uint256 chainId, uint256 notice) external pure returns (uint64) {
        return _checkedNotice(chainId, notice);
    }

    function pqKindFits(uint64 cap, uint64 budget) external pure returns (bool) {
        return _pqKindFits(cap, budget);
    }

    function checkGen1Kinds(IUARegistry reg, bool bls, bool hedera) external view {
        _checkGen1Kinds(reg, bls, hedera, false);
    }

    function checkGen1Kinds(IUARegistry reg, bool bls, bool hedera, bool pqz) external view {
        _checkGen1Kinds(reg, bls, hedera, pqz);
    }

    /// The chain's `PQZ` self-test verdict (`_pqPrecompiles`: no RPC in a test), default none.
    function forcePq(bool pqz) external {
        forcedPqz = pqz;
    }

    /// `DEPLOY_PQZ`, `PQZ_KEY_VERIFIER` for the next `deploy` (owner 2026-11-15).
    function setPqz(bool on, address pqzVerifier) external {
        (deployPqz, pqzKeyVerifier) = (on, pqzVerifier);
    }

    bytes internal pqzNode;

    /// What the node answers the PQZ words' probe (`PqzChainWords._pqzNode`): no RPC in a test; empty, a failed `eth_call`.
    function setPqzNode(bytes calldata answer) external {
        pqzNode = answer;
    }

    function _pqzNode() internal view override returns (bytes memory) {
        return pqzNode;
    }

    /// `_checkPqzCreationFit`'s rows.
    function pqzCreationRows() external pure returns (string[] memory) {
        return _pqzCreationRows();
    }

    address internal sinkGiven;

    /// Stands in for `POOL_SINK_POINTER` (the process env is shared by parallel tests); 0: `_poolSink` stores it.
    function setPoolSinkPointer(address p) external {
        sinkGiven = p;
    }

    function _poolSinkGiven() internal view override returns (address) {
        return sinkGiven;
    }

    /// `_deployPqz` alone on `f` (a deploy of this harness, its admin) with the registry `reg`, on the chain of `uid_`.
    function pqzOn(OpenFactory f, bytes32 uid_, address reg, address ska) external returns (string memory json) {
        (salt, uid) = (keccak256("scaas.deploy.v1"), uid_);
        _deployPqz(f, reg, ska, false);
        json = vm.serializeBytes32("deploy", "chain_uid", uid);
    }

    /// `_poolSink` alone on the chain of `uid_`: the pointer stored (or the given one checked).
    function poolSinkOf(bytes32 uid_) external returns (address) {
        uid = uid_;
        return _poolSink();
    }

    /// The PQZ continuation (`_continuePqz`) on `f`, this harness its admin, on the chain of `uid_`.
    function continuePqz(OpenFactory f, bytes32 uid_) external returns (string memory json) {
        (salt, uid) = (keccak256("scaas.deploy.v1"), uid_);
        _continuePqz(f);
        json = vm.serializeBytes32("deploy", "chain_uid", uid);
    }

    /// The payee cap of this harness's PQZ releases (SAU-0022), 4 unless set: no test reads the process's environment for it.
    function setBothMaxPayees(uint256 n) external {
        bothMax = n;
    }

    function _bothMaxPayees() internal view override returns (uint256) {
        return bothMax;
    }

    /// MD-5: `_cacheFits` of ML-DSA kind `i` at the (stood-in) block gas limit.
    function cacheFits(uint256 i) external view returns (bool) {
        return _cacheFits(i);
    }

    function _pqPrecompiles() internal view override returns (bool) {
        return forcedPqz;
    }

    function defaultNotice(uint256 chainId) external pure returns (uint256) {
        return _defaultNotice(chainId);
    }

    function _blockGasLimit() internal view override returns (uint256) {
        return gateLimit == 0 ? super._blockGasLimit() : gateLimit;
    }

    function _publicGate() internal view override returns (bool) {
        return gate == 0 ? super._publicGate() : gate == 2;
    }

    function _chainCodeLimit() internal view override returns (uint256) {
        return codeLimit == 0 ? super._chainCodeLimit() : codeLimit;
    }

    function _precompiles() internal override returns (bool, bool) {
        if (forced) return (forcedBls, forcedBnG2);
        return abi.decode(address(new UAPrecompileProbe()).code, (bool, bool));
    }
}
