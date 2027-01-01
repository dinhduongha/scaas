// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {EnvKit} from "./EnvKit.sol";
import {Vm} from "forge-std/Vm.sol";
import {OpenFactory} from "../../src/factory/OpenFactory.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {GovernanceLib} from "../../src/governance/GovernanceLib.sol";
import {RoleHolderLevelLib} from "../../src/governance/RoleHolderLevelLib.sol";
import {GovernanceBits} from "../../src/governance/GovernanceBits.sol";
import {TokenStore} from "../../src/metatx/TokenStore.sol";
import {WrappedLib} from "../../src/metatx/WrappedLib.sol";
import {MtxPipelineLib} from "../../src/metatx/MtxPipelineLib.sol";
import {HederaLib} from "../../src/hedera/HederaLib.sol";
import {TradeLib} from "../../src/trade/TradeLib.sol";
import {ZetherLib} from "../../src/zether/ZetherLib.sol";
import {ZetherWrappedLib} from "../../src/zether/ZetherWrappedLib.sol";
import {ZetherAuditorLib} from "../../src/zether/ZetherAuditorLib.sol";
import {ZetherSecondAuditorLib} from "../../src/zether/ZetherSecondAuditorLib.sol";
import {ZetherSecondAuditorVerifier} from "../../src/zether/ZetherSecondAuditorVerifier.sol";
import {ZetherPoolSecondAuditorLib} from "../../src/zether/pool/ZetherPoolSecondAuditorLib.sol";
import {ZetherPoolSecondAuditorVerifier} from "../../src/zether/pool/ZetherPoolSecondAuditorVerifier.sol";
import {ZetherSecondAuditorTaxLib} from "../../src/zether/ZetherSecondAuditorTaxLib.sol";
import {ZetherPoolSecondAuditorTaxLib} from "../../src/zether/pool/ZetherPoolSecondAuditorTaxLib.sol";
import {ZetherPoolSecondAuditorTaxVerifier} from "../../src/zether/pool/ZetherPoolSecondAuditorTaxVerifier.sol";
import {ZetherTaxLib} from "../../src/zether/ZetherTaxLib.sol";
import {IZetherTaxVerifier} from "../../src/zether/ZetherTaxVerifier.sol";
import {ZetherPoolLib} from "../../src/zether/pool/ZetherPoolLib.sol";
import {ZetherPoolSpendLib} from "../../src/zether/pool/ZetherPoolSpendLib.sol";
import {ZetherPoolTaxLib} from "../../src/zether/pool/ZetherPoolTaxLib.sol";
import {PoseidonBls} from "../../src/zether/pool/PoseidonBls.sol";
import {PqzStateLib} from "../../src/pqz/PqzStateLib.sol";
import {PqzSafety} from "../../src/pqz/PqzSafety.sol";
import {PqzSet} from "../../src/pqz/PqzSet.sol";
import {PqzTransferLib} from "../../src/pqz/PqzTransferLib.sol";
import {PqzBurnLib} from "../../src/pqz/PqzBurnLib.sol";
import {PqzViewLib} from "../../src/pqz/PqzViewLib.sol";
import {PqzPoolInitLib} from "../../src/pqz/pool/PqzPoolInitLib.sol";
import {PqzPoolDepositLib} from "../../src/pqz/pool/PqzPoolDepositLib.sol";
import {PqzPoolStmtLib} from "../../src/pqz/pool/PqzPoolStmtLib.sol";
import {PqzPoolWithdrawLib} from "../../src/pqz/pool/PqzPoolWithdrawLib.sol";
import {PqzPoolExitLib} from "../../src/pqz/pool/PqzPoolExitLib.sol";
import {PqzPoolViewLib} from "../../src/pqz/pool/PqzPoolViewLib.sol";
import {PqzPoolHashMds} from "../../src/pqz/pool/PqzPoolHashMds.sol";
import {PqzPoolHashP2} from "../../src/pqz/pool/PqzPoolHashP2.sol";
import {PqzWrappedLib} from "../../src/pqz/PqzWrappedLib.sol";
import {UARegistryCoreLib} from "../../src/ua/UARegistryCoreLib.sol";
import {UARegistryAuxLib} from "../../src/ua/UARegistryAuxLib.sol";
import {UARegistryRegLib} from "../../src/ua/UARegistryRegLib.sol";
import {UARegistryPayLib} from "../../src/ua/UARegistryPayLib.sol";
import {RegulatedLib} from "../../src/regulated/RegulatedLib.sol";
import {ConfTaxLib} from "../../src/regulated/ConfTaxLib.sol";
import {FaceLedgerLib} from "../../src/metatx/FaceLedgerLib.sol";
import {PqzAuditorLib} from "../../src/pqz/PqzAuditorLib.sol";
import {PqzSecondAuditorLib} from "../../src/pqz/PqzSecondAuditorLib.sol";
import {PqzSecondAuditorViewLib} from "../../src/pqz/PqzSecondAuditorViewLib.sol";
import {PqzSecondAuditorTaxLib} from "../../src/pqz/PqzSecondAuditorTaxLib.sol";
import {PqzTaxLib} from "../../src/pqz/PqzTaxLib.sol";
import {PqzPoolTaxLib} from "../../src/pqz/pool/PqzPoolTaxLib.sol";
import {PqzPoolSecondAuditorLib} from "../../src/pqz/pool/PqzPoolSecondAuditorLib.sol";
import {PqzPoolSecondAuditorTaxLib} from "../../src/pqz/pool/PqzPoolSecondAuditorTaxLib.sol";
import {ComplianceRegistry} from "../../src/regulated/ComplianceRegistry.sol";
import {deployKindModules, deployDexModules, kindModuleNames, kindImplArgs} from "../../script/KindModules.sol";
import {ImplArgs} from "../../src/metatx/ITokenModule.sol";

/// @notice A regulated release's `implArgs` (regulated-kinds spec §5, F-11; plan T29): the canonical `ComplianceRegistry`
///         runtime's code hash, `COMPLIANCE_REGISTRY_CODEHASH`.
function regArgs() pure returns (bytes memory) {
    return abi.encode(keccak256(type(ComplianceRegistry).runtimeCode));
}

/// @notice A plain release environment (plan 5g-Z2): no dependencies, no pinned libraries. Chain-neutral releases (plan
///         T71): the factory and `chain_uid` are the factory's own, not the env's; `factory` and `uid` stay as
///         arguments for the callers that also build the instance env (`instanceEnv`).
function plainEnv(
    address,
    /* factory */
    address ska,
    bytes32,
    /* uid */
    address registry,
    bool hedera
)
    pure
    returns (IFactoryToken.Env memory e)
{
    (e.registry, e.smartKeyAccountImpl, e.hedera) = (registry, ska, hedera);
}

/// @notice A `*_ZETHER` environment: `deps` = transfer, burn, inner-product verifier, disclosure (CTR-ZTH-0020).
function zetherEnv(
    address factory,
    bytes32 uid,
    address registry,
    address transfer,
    address burn,
    address innerProduct,
    address disclosure
) pure returns (IFactoryToken.Env memory e) {
    e = plainEnv(factory, address(0), uid, registry, false);
    e.deps = new address[](4);
    (e.deps[0], e.deps[1], e.deps[2], e.deps[3]) = (transfer, burn, innerProduct, disclosure);
}

/// @notice A `*_PQZ` environment: `deps` = the `PqzKeyVerifier`, the pool's sink key pointer (`ENV_PQZ_POOL_SINK`,
///         PQP-0005; 0 here: pool-off tokens read nothing, a pool token reverts `PoolSinkKeyMismatch`); the libraries are
///         the kind's link closure (`Catalogue.env` pins them, task 6).
function pqzEnv(address factory, bytes32 uid, address registry, address verifier)
    pure
    returns (IFactoryToken.Env memory e)
{
    return pqzEnv(factory, uid, registry, verifier, address(0));
}

/// @notice The same with the sink key pointer `sink` (pqz-pool L2 Task 7).
function pqzEnv(address factory, bytes32 uid, address registry, address verifier, address sink)
    pure
    returns (IFactoryToken.Env memory e)
{
    e = plainEnv(factory, address(0), uid, registry, false);
    e.deps = new address[](2);
    (e.deps[0], e.deps[1]) = (verifier, sink);
}

/// @notice The instance env a factory on chain `uid` with router `govRouter` composes from `e` (chain-neutral spec §3.2).
function instanceEnv(IFactoryToken.Env memory e, bytes32 uid, address govRouter)
    pure
    returns (IFactoryToken.ChainEnv memory c)
{
    return IFactoryToken.ChainEnv(uid, e.registry, govRouter, e.smartKeyAccountImpl, e.hedera, e.deps, e.params);
}

/// @notice The transitive link closure of `kind`'s release (metatx-split §4, R5; T66b §4.5: the implementation's link
///         references and each body module's, recursively; the modules themselves are pinned by `withModules`), each
///         library with its code hash. Checked against the artifacts' `linkReferences` by `LinkClosure.t.sol`.
function closureLibs(IOpenFactory.TokenKind kind) view returns (address[] memory l) {
    if (uint8(kind) >= 8) {
        // a regulated kind 8-13: its base kind's closure and `RegulatedLib` (regulated-kinds spec §6.1); the kinds that offer
        // the taxed confidential payment (10 to 13) also `ConfTaxLib` (module R's link reference), then 10 and 11
        // `ZetherTaxLib` (the face's and module Z's) and `ZetherPoolTaxLib` (module O's; CTR-ZTH-0094) and the second auditor's (SAU-0030), 12 and 13 `PqzTaxLib`
        // (module R's), `PqzPoolTaxLib` (module O's), `PqzSecondAuditorTaxLib` (the face's and module R's; SAU-0030) and
        // `PqzPoolSecondAuditorTaxLib` (the face's and module O's; SAU-0039)
        address[] memory base = closureLibs(IOpenFactory.TokenKind(uint8(kind) - 8));
        bool ztax = kind == IOpenFactory.TokenKind.NORMAL_ZETHER_REGULATED
            || kind == IOpenFactory.TokenKind.WRAPPED_ZETHER_REGULATED;
        bool ptax =
            kind == IOpenFactory.TokenKind.NORMAL_PQZ_REGULATED || kind == IOpenFactory.TokenKind.WRAPPED_PQZ_REGULATED;
        l = new address[](base.length + (ztax ? 7 : ptax ? 6 : 1));
        for (uint256 i; i < base.length; ++i) {
            l[i] = base[i];
        }
        l[base.length] = address(RegulatedLib);
        if (ztax || ptax) l[base.length + 1] = address(ConfTaxLib);
        if (ztax) (l[base.length + 2], l[base.length + 3]) = (address(ZetherTaxLib), address(ZetherPoolTaxLib));
        if (ztax) {
            (l[base.length + 4], l[base.length + 5], l[base.length + 6]) =
            (
                address(ZetherSecondAuditorTaxLib),
                address(ZetherPoolSecondAuditorTaxLib),
                address(ZetherPoolSecondAuditorTaxVerifier)
            );
        }
        if (ptax) (l[base.length + 2], l[base.length + 3]) = (address(PqzTaxLib), address(PqzPoolTaxLib));
        if (ptax) {
            l[base.length + 4] = address(PqzSecondAuditorTaxLib);
            l[base.length + 5] = address(PqzPoolSecondAuditorTaxLib);
        }
        return l;
    }
    bool und = kind == IOpenFactory.TokenKind.WRAPPED || kind == IOpenFactory.TokenKind.WRAPPED_ZETHER
        || kind == IOpenFactory.TokenKind.WRAPPED_PQZ;
    bool zth = kind == IOpenFactory.TokenKind.NORMAL_ZETHER || kind == IOpenFactory.TokenKind.WRAPPED_ZETHER;
    bool pqz = kind == IOpenFactory.TokenKind.NORMAL_PQZ || kind == IOpenFactory.TokenKind.WRAPPED_PQZ;
    bool zwr = kind == IOpenFactory.TokenKind.WRAPPED_ZETHER;
    bool pwr = kind == IOpenFactory.TokenKind.WRAPPED_PQZ;
    // T66b: the face and its body modules; `TradeLib` is no longer in it (module T compiles its code in, rule 4)
    l = new address[](4 + (und ? 1 : 0) + (zth ? 10 : 0) + (zwr ? 1 : 0) + (pqz ? 16 : 0) + (pwr ? 2 : 0));
    (l[0], l[1], l[2]) = (address(GovernanceLib), address(HederaLib), address(MtxPipelineLib));
    l[3] = address(RoleHolderLevelLib); // module A's link reference (CTR-GOV-0038)
    uint256 n = 4;
    if (und) l[n++] = address(WrappedLib);
    if (zth) l[n++] = address(ZetherLib);
    if (zth) l[n++] = address(ZetherPoolLib); // zether-pool L2 Task 14: `ZetherLib.init` links it (ZAP-0002)
    if (zth) l[n++] = address(PoseidonBls); // Task 17: `ZetherPoolLib`'s deposit links it (the leaf, the trees)
    if (zth) l[n++] = address(ZetherPoolSpendLib); // controller call 32: module O's spends link it (the split by flow)
    if (zth) (l[n], l[n + 1]) = (address(FaceLedgerLib), address(ZetherAuditorLib)); // the face's (ABS-0003)
    if (zth) n += 2;
    if (zth) {
        // the second auditor's (SAU-0030): the face's and modules Z's and O's, each with the verifier it links
        (l[n], l[n + 1]) = (address(ZetherSecondAuditorLib), address(ZetherSecondAuditorVerifier));
        (l[n + 2], l[n + 3]) = (address(ZetherPoolSecondAuditorLib), address(ZetherPoolSecondAuditorVerifier));
        n += 4;
    }
    if (zwr) l[n++] = address(ZetherWrappedLib);
    if (pqz) {
        (l[n], l[n + 1], l[n + 2], l[n + 3]) =
        (address(PqzStateLib), address(PqzTransferLib), address(PqzBurnLib), address(PqzViewLib));
        l[n + 4] = address(PqzPoolInitLib); // PqzStateLib's link reference (the pool's resolution, PQP-0002)
        l[n + 5] = address(PqzPoolDepositLib); // module O's link reference (step 1, PQP-0020; Task 10)
        l[n + 6] = address(PqzPoolStmtLib); // PqzPoolDepositLib's and module O's link reference (step 2, PQP-0021; Task 11)
        (l[n + 7], l[n + 8]) = (address(PqzPoolHashMds), address(PqzPoolHashP2)); // module O's `_poolHash` (T11-1)
        l[n + 9] = address(PqzPoolWithdrawLib); // module O's link reference (the spends, PQP-0026; Task 13)
        l[n + 10] = address(PqzPoolExitLib); // module O's link reference (the ragequit, PQP-0030; Task 17)
        l[n + 11] = address(PqzPoolViewLib); // module O's link reference (the views, PQP-0042; Task 21)
        l[n + 12] = address(PqzAuditorLib); // the face's and the payment libraries' link reference (CTR-GOV-0037)
        l[n + 13] = address(PqzSecondAuditorViewLib); // the face's (SAU-0035)
        l[n + 14] = address(PqzSecondAuditorLib); // the face's and module Q's (SAU-0030)
        l[n + 15] = address(PqzPoolSecondAuditorLib); // the face's and module O's (SAU-0033)
        n += 16;
    }
    if (pwr) (l[n], l[n + 1]) = (address(PqzWrappedLib), address(FaceLedgerLib)); // the second the face's, at its size line
}

/// @notice The link closure of the DEX's release (its modules' link references; CTR-DEX-0024, CTR-GOV-0038).
function dexClosureLibs() pure returns (address[] memory l) {
    l = new address[](3);
    (l[0], l[1], l[2]) = (address(GovernanceLib), address(TradeLib), address(RoleHolderLevelLib));
}

/// @notice The link closure of `UARegistry` (typed-signing R2; T66b 3.1b: two libraries by domain; owner 2026-11-19: three,
///         `UARegistryRegLib` split from the core; owner 2026-12-06, plan 2026-12-05-pqz-anonymity-l2 Task 25-0: four,
///         + `UARegistryPayLib`; in the order of its `linkReferences`, by source path, each library's own
///         first). No release env pins it: the registry has no factory, its init code embeds the
///         addresses. Checked against `linkReferences` by `LinkClosure.t.sol`.
function registryClosureLibs() pure returns (address[] memory l) {
    l = new address[](4);
    (l[0], l[1], l[2], l[3]) =
    (address(UARegistryAuxLib), address(UARegistryCoreLib), address(UARegistryRegLib), address(UARegistryPayLib));
}

/// @notice `e` with `kind`'s link closure pinned (libraries and their code hashes).
function pinned(IFactoryToken.Env memory e, IOpenFactory.TokenKind kind) view returns (IFactoryToken.Env memory) {
    e.libs = closureLibs(kind);
    e.libCodeHashes = new bytes32[](e.libs.length);
    for (uint256 i; i < e.libs.length; ++i) {
        e.libCodeHashes[i] = e.libs[i].codehash;
    }
    return e;
}

/// @notice A copy of `e`'s head and arrays' references (the release helpers then replace `libs` / `libCodeHashes` on the copy,
///         never on the caller's struct: pqz-pool L2 Task 7 found a setUp reusing one env for four kinds whose fourth release
///         carried the three before's modules, 35 libraries > `MAX_LIBS`, 32 then).
function envCopy(IFactoryToken.Env memory e) pure returns (IFactoryToken.Env memory) {
    return IFactoryToken.Env(e.registry, e.smartKeyAccountImpl, e.hedera, e.deps, e.params, e.libs, e.libCodeHashes);
}

/// @notice `e` with the release's body modules pinned too (T66b §4.5: `OpenFactory` refuses a module outside the env).
function withModules(IFactoryToken.Env memory e, address[] memory ms) view returns (IFactoryToken.Env memory) {
    address[] memory l = new address[](e.libs.length + ms.length);
    bytes32[] memory h = new bytes32[](l.length);
    for (uint256 i; i < e.libs.length; ++i) {
        (l[i], h[i]) = (e.libs[i], e.libCodeHashes[i]);
    }
    for (uint256 i; i < ms.length; ++i) {
        (l[e.libs.length + i], h[e.libs.length + i]) = (ms[i], ms[i].codehash);
    }
    (e.libs, e.libCodeHashes) = (l, h);
    return e;
}

/// @notice The registrar's catalogue calls for tests (plan 5g-Z2): publish an env, deploy a release from init code.
///         Each call pranks the registrar once, so a caller must not hold a `startPrank`.
library Catalogue {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    /// @dev ZTX-0025: `e` for kinds 10 and 11 with the taxed release's positions added to a base env of four (position 4
    ///      zero, no pool) or five (the pool, with its own taxed verifier); any other env as it is. The verifiers are at
    ///      CREATE2 addresses of the caller, so equal envs stay equal.
    function taxed(IOpenFactory.TokenKind kind, IFactoryToken.Env memory e)
        internal
        returns (IFactoryToken.Env memory)
    {
        bool ztax = kind == IOpenFactory.TokenKind.NORMAL_ZETHER_REGULATED
            || kind == IOpenFactory.TokenKind.WRAPPED_ZETHER_REGULATED;
        uint256 n = e.deps.length;
        if (!ztax || (n != 4 && n != 5)) return e;
        e = envCopy(e);
        address[] memory d = new address[](n + 2);
        for (uint256 i; i < n; ++i) {
            d[i] = e.deps[i];
        }
        d[5] = taxVerifier(e.deps[2]);
        if (n == 5) {
            d[6] = poolTaxVerifier(d[5]);
        }
        e.deps = d;
        return e;
    }

    /// The pool's taxed verifier on the inner-product verifier of the balance's (`ENV_ZETHER_POOL_TAX`).
    function poolTaxVerifier(address tax) internal returns (address) {
        return _once(
            "ZetherPoolTaxVerifier.sol:ZetherPoolTaxVerifier",
            abi.encode(address(IZetherTaxVerifier(tax).innerProduct()))
        );
    }

    /// @dev The taxed verifier over the built inner-product verifier `ip`, by CREATE2 from artifacts (no creation code in
    ///      the test's own bytecode), deployed once.
    function taxVerifier(address ip) internal returns (address) {
        return _once(
            "ZetherTaxVerifier.sol:ZetherTaxVerifierBls12381",
            abi.encode(_once("ZetherTaxInnerProduct.sol:ZetherTaxInnerProductVerifierBls12381", abi.encode(ip)))
        );
    }

    function _once(string memory artifact, bytes memory args) private returns (address at) {
        at = vm.computeCreate2Address(0, keccak256(bytes.concat(vm.getCode(artifact), args)), address(this));
        if (at.code.length == 0) assert(vm.deployCode(artifact, args, bytes32(0)) == at);
    }

    /// @dev `e` as the kind's latest env: reused when equal to the latest, else published as the next version.
    function env(OpenFactory f, IOpenFactory.TokenKind kind, IFactoryToken.Env memory e) internal returns (uint16 v) {
        e = taxed(kind, e);
        if (e.libs.length == 0) e = pinned(e, kind); // an env with no pins gets the kind's link closure
        v = f.latestTokenEnvVersion(kind);
        if (v != 0 && keccak256(abi.encode(f.tokenEnvOf(kind, v))) == keccak256(abi.encode(e))) return v;
        v += 1;
        vm.prank(address(uint160(uint256(f.admin()))));
        f.publishTokenEnv(kind, v, EnvKit.uidOf(address(f)), e);
    }

    /// @dev Release `version` of `kind` from `code` (init code without arguments) on env `e`.
    function release(
        OpenFactory f,
        IOpenFactory.TokenKind kind,
        uint64 version,
        IFactoryToken.Env memory e,
        bytes memory code
    ) internal returns (address) {
        return release(f, kind, version, e, code, "");
    }

    /// @dev As above with the release's `implArgs` (a regulated kind 8-13: `regArgs()`, plan T29).
    ///      T66b: the kind's body modules are deployed for `f` first, pinned in the env beside its link closure, and named in
    ///      the release's `implArgs` (`coreArgs` is the kind's own: "" or `regArgs()`).
    function release(
        OpenFactory f,
        IOpenFactory.TokenKind kind,
        uint64 version,
        IFactoryToken.Env memory e,
        bytes memory code,
        bytes memory coreArgs
    ) internal returns (address) {
        (address[] memory ms, bytes memory implArgs) = deployKindModules(uint8(kind), address(f), coreArgs);
        e = envCopy(e); // `pinned` and `withModules` write their argument: a caller's env reused for another kind stays its own
        uint16 v = env(f, kind, withModules(e.libs.length == 0 ? pinned(e, kind) : e, ms));
        return _deployRelease(f, kind, version, v, code, implArgs);
    }

    /// @dev The admin's own deploy (its own approval) with the factory's chain word (Fable recheck-2 P3-1).
    function _deployRelease(
        OpenFactory f,
        IOpenFactory.TokenKind kind,
        uint64 version,
        uint16 v,
        bytes memory code,
        bytes memory implArgs
    ) private returns (address) {
        bytes32 u = EnvKit.uidOf(address(f));
        bool pool = kind == IOpenFactory.TokenKind.NORMAL_PQZ || kind == IOpenFactory.TokenKind.WRAPPED_PQZ;
        PoolSchedule memory was;
        if (pool) was = poolScheduleOn();
        vm.prank(address(uint160(uint256(f.admin()))));
        address at = f.deployTokenImplementation(kind, version, v, code, implArgs, u);
        if (pool) poolScheduleOff(was);
        return at;
    }

    /// @dev How `poolScheduleOn` answered op 15 for a deploy: by a mock (`word` the mocked word before) or by code
    ///      etched (`code` the code before).
    struct PoolSchedule {
        uint8 how; // 0 nothing done, 1 mocked, 2 etched
        bytes32 word;
        bytes code;
    }

    /// @dev PWR-0016 (pqz-pool L2 Task 24b): a kind 4 / 5 release under a verifier env publishes only where op 15
    ///      answers `POOL_SELFTEST`. For the deploy alone: code at the precompile's address (a stand-in) is replaced by a
    ///      one-word responder (its code back after, its storage kept, never called here: an unconfigured stand-in fails
    ///      the test on op 15); without code (or the one byte a mock leaves) a mocked word is mocked to `POOL_SELFTEST`
    ///      and back, and no answer is a responder etched and removed after. A fixture's tokens after the deploy see the
    ///      precompile they saw before (pool-off, or the stand-in).
    function poolScheduleOn() internal returns (PoolSchedule memory was) {
        if (!PqzSet.HAS_POOL) return was;
        address pqz = PqzSafety.PQZ;
        was.code = pqz.code;
        if (was.code.length <= 1) {
            (bool ok, bytes memory ret) = pqz.staticcall(hex"0f00000000");
            if (ok && ret.length == 32) {
                was.word = bytes32(ret);
                if (was.word == PqzSet.POOL_SELFTEST) return was;
                vm.mockCall(pqz, hex"0f00000000", abi.encode(PqzSet.POOL_SELFTEST));
                was.how = 1;
                return was;
            }
        }
        vm.etch(pqz, abi.encodePacked(hex"7f", PqzSet.POOL_SELFTEST, hex"60005260206000f3"));
        was.how = 2;
    }

    function poolScheduleOff(PoolSchedule memory was) internal {
        if (was.how == 1) vm.mockCall(PqzSafety.PQZ, hex"0f00000000", abi.encode(was.word));
        else if (was.how == 2) vm.etch(PqzSafety.PQZ, was.code);
    }

    /// @dev A plain release on `plainEnv(f, ska, f.chainUid(), registry, hedera)`.
    function plain(
        OpenFactory f,
        IOpenFactory.TokenKind kind,
        uint64 version,
        bytes memory code,
        address registry,
        address ska,
        bool hedera
    ) internal returns (address) {
        return release(f, kind, version, plainEnv(address(f), ska, f.chainUid(), registry, hedera), code);
    }

    /// @dev DEX release `version` from `code` on a DEX env with `ska` (published once per distinct env). T66b §4.2: the
    ///      admin module D is deployed for `f` first, pinned in the env beside the libraries, and named in `implArgs`.
    function dex(OpenFactory f, uint64 version, bytes memory code, address ska) internal returns (address) {
        return dex(f, version, code, ska, address(0));
    }

    /// @dev As above on a DEX env naming `registry` (G1, CTR-GOV-0033: a DEX on a later registry generation).
    function dex(OpenFactory f, uint64 version, bytes memory code, address ska, address registry)
        internal
        returns (address)
    {
        (address[] memory ms, bytes memory implArgs) = _dexModules(f);
        uint16 v = _dexEnvVersion(f, _dexEnv(f, ska, registry, ms));
        vm.prank(address(uint160(uint256(f.admin()))));
        return f.deployDexImplementation(version, v, code, implArgs, EnvKit.uidOf(address(f)));
    }

    /// @dev `e`'s DEX env version: the latest when equal, else published as the next.
    function _dexEnvVersion(OpenFactory f, IFactoryToken.Env memory e) private returns (uint16 v) {
        v = f.latestDexEnvVersion();
        if (v == 0 || keccak256(abi.encode(f.dexEnvOf(v))) != keccak256(abi.encode(e))) {
            vm.prank(address(uint160(uint256(f.admin()))));
            f.publishDexEnv(++v, EnvKit.uidOf(address(f)), e);
        }
    }

    function _dexEnv(OpenFactory f, address ska, address registry, address[] memory ms)
        private
        view
        returns (IFactoryToken.Env memory e)
    {
        e = plainEnv(address(f), ska, f.chainUid(), registry, false);
        e = withModules(e, dexClosureLibs());
        e = withModules(e, ms);
    }

    /// @dev The D of the latest DEX env when it serves `f` (so one env serves every release of a test), else a new one.
    function _dexModules(OpenFactory f) private returns (address[] memory ms, bytes memory implArgs) {
        uint16 v = f.latestDexEnvVersion();
        if (v != 0) {
            address[] memory l = f.dexEnvOf(v).libs;
            if (l.length == 5 && l[3].code.length != 0 && l[4].code.length != 0) {
                ms = new address[](2);
                (ms[0], ms[1]) = (l[3], l[4]);
                return (ms, abi.encode(ImplArgs(ms)));
            }
        }
        return deployDexModules(address(f));
    }

    /// @dev Where `deployTokenImplementation(kind, version, any env, code, "")` puts the release: chain-neutral, the env is not
    ///      in its init code (chain-neutral spec §6.1).
    function predict(OpenFactory f, IOpenFactory.TokenKind kind, uint64 version, bytes memory code)
        internal
        pure
        returns (address)
    {
        return predict(f, kind, version, code, "");
    }

    /// @dev As above with the release's `implArgs` (T66b: a token kind's body modules).
    function predict(
        OpenFactory f,
        IOpenFactory.TokenKind kind,
        uint64 version,
        bytes memory code,
        bytes memory implArgs
    ) internal pure returns (address) {
        return vm.computeCreate2Address(
            keccak256(abi.encode(kind, version)),
            keccak256(bytes.concat(code, abi.encode(address(f), implArgs))),
            address(f)
        );
    }

    /// @dev T66b: the body modules env `v` of `kind` pins (its last libs, as `release` appends them).
    function modulesOn(OpenFactory f, IOpenFactory.TokenKind kind, uint16 v)
        internal
        view
        returns (address[] memory ms)
    {
        address[] memory l = f.tokenEnvOf(kind, v).libs;
        ms = new address[](kindModuleNames(uint8(kind)).length);
        for (uint256 i; i < ms.length; ++i) {
            ms[i] = l[l.length - ms.length + i];
        }
    }

    /// @dev T66b: the `implArgs` of a further release of `kind` on the modules env `v` pins (`coreArgs` "" or `regArgs()`).
    function argsOn(OpenFactory f, IOpenFactory.TokenKind kind, uint16 v, bytes memory coreArgs)
        internal
        view
        returns (bytes memory)
    {
        return kindImplArgs(uint8(kind), modulesOn(f, kind, v), coreArgs);
    }
}
