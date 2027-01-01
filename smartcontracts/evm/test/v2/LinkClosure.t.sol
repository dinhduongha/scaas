// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzPoolPermMds} from "../../src/pqz/pool/PqzPoolPermMds.sol";
import {PqzPoolPermP2} from "../../src/pqz/pool/PqzPoolPermP2.sol";
import {Test} from "forge-std/Test.sol";
import {DeployHarness} from "../helpers/DeployHarness.sol";
import {OpenFactory} from "../../src/factory/OpenFactory.sol";
import {OpenFactoryLib} from "../../src/factory/OpenFactoryLib.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {GovernanceLib} from "../../src/governance/GovernanceLib.sol";
import {RoleHolderLevelLib} from "../../src/governance/RoleHolderLevelLib.sol";
import {GovernanceRouterLib} from "../../src/governance/GovernanceRouterLib.sol";
import {WrapLimitsHashLib} from "../../src/governance/WrapLimitsHashLib.sol";
import {GovernanceBits} from "../../src/governance/GovernanceBits.sol";
import {TokenStore} from "../../src/metatx/TokenStore.sol";
import {WrappedLib} from "../../src/metatx/WrappedLib.sol";
import {MtxPipelineLib} from "../../src/metatx/MtxPipelineLib.sol";
import {HederaLib} from "../../src/hedera/HederaLib.sol";
import {TradeLib} from "../../src/trade/TradeLib.sol";
import {ZetherLib} from "../../src/zether/ZetherLib.sol";
import {ZetherPoolLib} from "../../src/zether/pool/ZetherPoolLib.sol";
import {ZetherPoolSpendLib} from "../../src/zether/pool/ZetherPoolSpendLib.sol";
import {PoseidonBls} from "../../src/zether/pool/PoseidonBls.sol";
import {ZetherWrappedLib} from "../../src/zether/ZetherWrappedLib.sol";
import {PqzStateLib} from "../../src/pqz/PqzStateLib.sol";
import {PqzTransferLib} from "../../src/pqz/PqzTransferLib.sol";
import {PqzBurnLib} from "../../src/pqz/PqzBurnLib.sol";
import {PqzViewLib} from "../../src/pqz/PqzViewLib.sol";
import {PqzPoolInitLib} from "../../src/pqz/pool/PqzPoolInitLib.sol";
import {PqzPoolDepositLib} from "../../src/pqz/pool/PqzPoolDepositLib.sol";
import {PqzPoolWithdrawLib} from "../../src/pqz/pool/PqzPoolWithdrawLib.sol";
import {PqzPoolExitLib} from "../../src/pqz/pool/PqzPoolExitLib.sol";
import {PqzPoolViewLib} from "../../src/pqz/pool/PqzPoolViewLib.sol";
import {PqzPoolStmtLib} from "../../src/pqz/pool/PqzPoolStmtLib.sol";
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
import {ZetherAuditorLib} from "../../src/zether/ZetherAuditorLib.sol";
import {ZetherSecondAuditorLib} from "../../src/zether/ZetherSecondAuditorLib.sol";
import {ZetherSecondAuditorVerifier} from "../../src/zether/ZetherSecondAuditorVerifier.sol";
import {ZetherPoolSecondAuditorLib} from "../../src/zether/pool/ZetherPoolSecondAuditorLib.sol";
import {ZetherPoolSecondAuditorVerifier} from "../../src/zether/pool/ZetherPoolSecondAuditorVerifier.sol";
import {ZetherSecondAuditorTaxLib} from "../../src/zether/ZetherSecondAuditorTaxLib.sol";
import {ZetherPoolSecondAuditorTaxLib} from "../../src/zether/pool/ZetherPoolSecondAuditorTaxLib.sol";
import {ZetherPoolSecondAuditorTaxVerifier} from "../../src/zether/pool/ZetherPoolSecondAuditorTaxVerifier.sol";
import {ZetherTaxLib} from "../../src/zether/ZetherTaxLib.sol";
import {ZetherPoolTaxLib} from "../../src/zether/pool/ZetherPoolTaxLib.sol";
import {PqzSecondAuditorTaxLib} from "../../src/pqz/PqzSecondAuditorTaxLib.sol";
import {PqzTaxLib} from "../../src/pqz/PqzTaxLib.sol";
import {PqzPoolTaxLib} from "../../src/pqz/pool/PqzPoolTaxLib.sol";
import {PqzPoolSecondAuditorLib} from "../../src/pqz/pool/PqzPoolSecondAuditorLib.sol";
import {PqzPoolSecondAuditorTaxLib} from "../../src/pqz/pool/PqzPoolSecondAuditorTaxLib.sol";
import {ZetherPoolKeys} from "../../src/zether/pool/keys/ZetherPoolKeys.sol";
import {ZetherPoolKeysPart0} from "../../src/zether/pool/keys/ZetherPoolKeysPart0.sol";
import {ZetherPoolKeysPart1} from "../../src/zether/pool/keys/ZetherPoolKeysPart1.sol";
import {ZetherPoolKeysPart2} from "../../src/zether/pool/keys/ZetherPoolKeysPart2.sol";
import {SmartKeyAccountFactory} from "../../src/account/SmartKeyAccountFactory.sol";
import {ZUID} from "../zether/helpers/ZetherFixture.sol";
import {closureLibs, dexClosureLibs, registryClosureLibs, regArgs} from "../helpers/Catalogue.sol";
import {kindModuleNames, deployKindModules, deployDexModules} from "../../script/KindModules.sol";
import {ITokenModules} from "../../src/metatx/ITokenModule.sol";
import {PqzKeyVerifierStandIn} from "../governance/GovDeploy.t.sol";
import {PqzSafety} from "../../src/pqz/PqzSafety.sol";
import {PqzSet} from "../../src/pqz/PqzSet.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {ZetherPoolStore} from "../../src/zether/pool/ZetherPoolStore.sol";
import {ZetherFold} from "../../src/zether/ZetherFold.sol";
import {ZetherPoolTypes} from "../../src/zether/pool/ZetherPoolTypes.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {Catalogue} from "../helpers/Catalogue.sol";
import {DelegateScan} from "../helpers/DelegateScan.sol";

/// One DELEGATECALL site with two callers, as `ZetherLayer._lib`.
contract SharedSite {
    function a(bytes calldata d) external returns (bytes memory) {
        return _lib(address(HederaLib), d);
    }

    function b(bytes calldata d) external returns (bytes memory) {
        return _lib(address(TradeLib), d);
    }

    function _lib(address lib, bytes calldata d) private returns (bytes memory r) {
        bool ok;
        (ok, r) = lib.delegatecall(d);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(r, 32), mload(r))
            }
        }
    }
}

/// The target handed over as an argument.
contract ArgumentSite {
    function a(address lib, bytes calldata d) external returns (bool ok) {
        (ok,) = lib.delegatecall(d);
    }
}

/// @notice metatx-split task 6 (spec §4, R5, R6): a release's `Env.libs` is the transitive link closure of its
///         implementation, read from the artifacts' `linkReferences` (each library's own, recursively); and no closure
///         library can self-destruct, CALLCODE or (bar the named ones) DELEGATECALL. T66b §4.5 (Fable P2-3): the closure is
///         the implementation's link references, its body modules (`modules()`) and each module's link references,
///         recursively; the env pins the modules after the libraries; every module passes the opcode scan.
contract LinkClosureTest is Test {
    IOpenFactory.TokenKind constant NORMAL = IOpenFactory.TokenKind.NORMAL;
    string[] internal names = [
        "GovernanceLib",
        "HederaLib",
        "TradeLib",
        "MtxPipelineLib",
        "WrappedLib",
        "ZetherLib",
        "ZetherWrappedLib",
        "PqzStateLib",
        "PqzTransferLib",
        "PqzBurnLib",
        "PqzViewLib",
        "PqzWrappedLib",
        "PqzPoolInitLib",
        "PqzPoolDepositLib",
        "PqzPoolWithdrawLib",
        "PqzPoolExitLib",
        "PqzPoolViewLib",
        "PqzPoolStmtLib",
        "PqzPoolHashMds",
        "PqzPoolHashP2",
        "UARegistryCoreLib",
        "UARegistryAuxLib",
        "UARegistryRegLib",
        "UARegistryPayLib",
        "RegulatedLib",
        "ConfTaxLib",
        "ZetherTaxLib",
        "ZetherPoolTaxLib",
        "PqzTaxLib",
        "PqzPoolTaxLib",
        "ZetherPoolKeys",
        "ZetherPoolKeysPart0",
        "ZetherPoolKeysPart1",
        "ZetherPoolKeysPart2",
        "ZetherPoolLib",
        "PoseidonBls",
        "ZetherPoolSpendLib",
        "RoleHolderLevelLib",
        "GovernanceRouterLib",
        "WrapLimitsHashLib",
        "PqzAuditorLib",
        "FaceLedgerLib",
        "ZetherAuditorLib",
        "ZetherSecondAuditorLib",
        "ZetherSecondAuditorVerifier",
        "ZetherPoolSecondAuditorLib",
        "ZetherPoolSecondAuditorVerifier",
        "ZetherSecondAuditorTaxLib",
        "ZetherPoolSecondAuditorTaxLib",
        "ZetherPoolSecondAuditorTaxVerifier",
        "PqzSecondAuditorViewLib",
        "PqzSecondAuditorLib",
        "PqzSecondAuditorTaxLib",
        "PqzPoolSecondAuditorLib",
        "PqzPoolSecondAuditorTaxLib"
    ];

    function _addr(string memory n) internal pure returns (address a) {
        bytes32 h = keccak256(bytes(n));
        if (h == keccak256("GovernanceLib")) return address(GovernanceLib);
        if (h == keccak256("HederaLib")) return address(HederaLib);
        if (h == keccak256("TradeLib")) return address(TradeLib);
        if (h == keccak256("MtxPipelineLib")) return address(MtxPipelineLib);
        if (h == keccak256("WrappedLib")) return address(WrappedLib);
        if (h == keccak256("ZetherLib")) return address(ZetherLib);
        if (h == keccak256("ZetherWrappedLib")) return address(ZetherWrappedLib);
        if (h == keccak256("PqzStateLib")) return address(PqzStateLib);
        if (h == keccak256("PqzTransferLib")) return address(PqzTransferLib);
        if (h == keccak256("PqzBurnLib")) return address(PqzBurnLib);
        if (h == keccak256("PqzViewLib")) return address(PqzViewLib);
        if (h == keccak256("PqzWrappedLib")) return address(PqzWrappedLib);
        if (h == keccak256("PqzPoolInitLib")) return address(PqzPoolInitLib);
        if (h == keccak256("PqzPoolDepositLib")) return address(PqzPoolDepositLib);
        if (h == keccak256("PqzPoolWithdrawLib")) return address(PqzPoolWithdrawLib);
        if (h == keccak256("PqzPoolExitLib")) return address(PqzPoolExitLib);
        if (h == keccak256("PqzPoolViewLib")) return address(PqzPoolViewLib);
        if (h == keccak256("PqzPoolStmtLib")) return address(PqzPoolStmtLib);
        if (h == keccak256("PqzPoolHashMds")) return address(PqzPoolHashMds);
        if (h == keccak256("PqzPoolHashP2")) return address(PqzPoolHashP2);
        if (h == keccak256("UARegistryCoreLib")) return address(UARegistryCoreLib);
        if (h == keccak256("UARegistryAuxLib")) return address(UARegistryAuxLib);
        if (h == keccak256("UARegistryRegLib")) return address(UARegistryRegLib);
        if (h == keccak256("UARegistryPayLib")) return address(UARegistryPayLib);
        if (h == keccak256("RegulatedLib")) return address(RegulatedLib);
        if (h == keccak256("ConfTaxLib")) return address(ConfTaxLib);
        if (h == keccak256("ZetherTaxLib")) return address(ZetherTaxLib);
        if (h == keccak256("ZetherPoolTaxLib")) return address(ZetherPoolTaxLib);
        if (h == keccak256("PqzTaxLib")) return address(PqzTaxLib);
        if (h == keccak256("PqzSecondAuditorTaxLib")) return address(PqzSecondAuditorTaxLib);
        if (h == keccak256("PqzPoolTaxLib")) return address(PqzPoolTaxLib);
        if (h == keccak256("PqzPoolSecondAuditorLib")) return address(PqzPoolSecondAuditorLib);
        if (h == keccak256("PqzPoolSecondAuditorTaxLib")) return address(PqzPoolSecondAuditorTaxLib);
        if (h == keccak256("ZetherPoolKeys")) return address(ZetherPoolKeys);
        if (h == keccak256("ZetherPoolKeysPart0")) return address(ZetherPoolKeysPart0);
        if (h == keccak256("ZetherPoolKeysPart1")) return address(ZetherPoolKeysPart1);
        if (h == keccak256("ZetherPoolKeysPart2")) return address(ZetherPoolKeysPart2);
        if (h == keccak256("ZetherPoolLib")) return address(ZetherPoolLib);
        if (h == keccak256("PoseidonBls")) return address(PoseidonBls);
        if (h == keccak256("ZetherPoolSpendLib")) return address(ZetherPoolSpendLib);
        if (h == keccak256("RoleHolderLevelLib")) return address(RoleHolderLevelLib);
        if (h == keccak256("GovernanceRouterLib")) return address(GovernanceRouterLib);
        if (h == keccak256("WrapLimitsHashLib")) return address(WrapLimitsHashLib);
        if (h == keccak256("PqzAuditorLib")) return address(PqzAuditorLib);
        if (h == keccak256("PqzSecondAuditorLib")) return address(PqzSecondAuditorLib);
        if (h == keccak256("PqzSecondAuditorViewLib")) return address(PqzSecondAuditorViewLib);
        if (h == keccak256("FaceLedgerLib")) return address(FaceLedgerLib);
        if (h == keccak256("ZetherAuditorLib")) return address(ZetherAuditorLib);
        if (h == keccak256("ZetherSecondAuditorLib")) return address(ZetherSecondAuditorLib);
        if (h == keccak256("ZetherSecondAuditorVerifier")) return address(ZetherSecondAuditorVerifier);
        if (h == keccak256("ZetherPoolSecondAuditorLib")) return address(ZetherPoolSecondAuditorLib);
        if (h == keccak256("ZetherPoolSecondAuditorVerifier")) return address(ZetherPoolSecondAuditorVerifier);
        if (h == keccak256("ZetherSecondAuditorTaxLib")) return address(ZetherSecondAuditorTaxLib);
        if (h == keccak256("ZetherPoolSecondAuditorTaxLib")) return address(ZetherPoolSecondAuditorTaxLib);
        if (h == keccak256("ZetherPoolSecondAuditorTaxVerifier")) return address(ZetherPoolSecondAuditorTaxVerifier);
        revert(string.concat("unknown library ", n));
    }

    /// @dev The artifacts of this build: `FOUNDRY_OUT` when set (`script/pqz/at-set.sh` builds into `out/at-set-<set>`), else
    ///      `out`. A fixed `out/` read another build's artifacts, or none on a fresh checkout.
    function _json(string memory file, string memory contractName) internal view returns (string memory) {
        string memory out = vm.envOr("FOUNDRY_OUT", string("out"));
        return vm.readFile(string.concat(out, "/", file, ".sol/", contractName, ".json"));
    }

    /// @dev `n`'s transitive link closure, appended to `acc` (names, no duplicates).
    function _closure(string memory n, string[] memory acc) internal view returns (string[] memory) {
        return _closure(n, n, acc);
    }

    /// @dev The same for contract `n` of source file `file` (a body module sits in its kind's `<Kind>Modules.sol`).
    function _closure(string memory file, string memory n, string[] memory acc)
        internal
        view
        returns (string[] memory)
    {
        string memory j = _json(file, n);
        string memory base = ".bytecode.linkReferences";
        string[] memory files = vm.parseJsonKeys(j, base);
        for (uint256 i; i < files.length; ++i) {
            string[] memory libs = vm.parseJsonKeys(j, string.concat(base, "[\"", files[i], "\"]"));
            for (uint256 k; k < libs.length; ++k) {
                bool seen;
                for (uint256 m; m < acc.length; ++m) {
                    if (keccak256(bytes(acc[m])) == keccak256(bytes(libs[k]))) seen = true;
                }
                if (seen) continue;
                string[] memory grown = new string[](acc.length + 1);
                for (uint256 m; m < acc.length; ++m) {
                    grown[m] = acc[m];
                }
                grown[acc.length] = libs[k];
                acc = _closure(libs[k], libs[k], grown);
            }
        }
        return acc;
    }

    /// @dev The library closure of a release (T66b §4.5): `impl`'s link references and those of each module artifact in
    ///      `mods` (`File.sol:Name`), recursively; the DEX's `mods` is its D.
    function _releaseClosure(string memory impl, string[] memory mods) internal view returns (string[] memory c) {
        c = _closure(impl, new string[](0));
        for (uint256 i; i < mods.length; ++i) {
            string[] memory p = vm.split(mods[i], ":");
            c = _closure(vm.replace(p[0], ".sol", ""), p[1], c);
        }
    }

    /// @dev `e.libs` is exactly `impl`'s release closure followed by `modules` (the release's `modules()`; none for a
    ///      fixture env, which `withModules` completes), each with its code hash. Its own call frame (`this.`), so the
    ///      artifacts it parses leave memory with it (12 kinds' modules in one frame ran out of memory).
    function _assertEnvIsClosure(
        string memory label,
        string memory impl,
        string[] memory mods,
        address[] memory modules,
        IFactoryToken.Env memory e
    ) internal view {
        this.assertEnvIsClosure(label, impl, mods, modules, e);
    }

    function assertEnvIsClosure(
        string memory label,
        string memory impl,
        string[] memory mods,
        address[] memory modules,
        IFactoryToken.Env memory e
    ) external view {
        string[] memory c = _releaseClosure(impl, mods);
        assertEq(e.libs.length, c.length + modules.length, string.concat(label, ": number of libraries and modules"));
        assertEq(e.libCodeHashes.length, e.libs.length, string.concat(label, ": number of pins"));
        for (uint256 k; k < c.length; ++k) {
            bool found;
            for (uint256 i; i < c.length; ++i) {
                if (e.libs[i] == _addr(c[k])) {
                    found = true;
                    assertEq(e.libCodeHashes[i], e.libs[i].codehash);
                }
            }
            assertTrue(found, string.concat(label, ": missing ", c[k]));
        }
        for (uint256 i; i < modules.length; ++i) {
            assertEq(e.libs[c.length + i], modules[i], string.concat(label, ": module pin"));
            assertEq(e.libCodeHashes[c.length + i], modules[i].codehash, string.concat(label, ": module code hash"));
        }
    }

    function _dexMods() internal pure returns (string[] memory m) {
        m = new string[](2);
        m[0] = "SCaaSDexAdmin.sol:SCaaSDexGovernanceModule";
        m[1] = "SCaaSDexLiquidityModule.sol:SCaaSDexLiquidityModule";
    }

    function _mods(IOpenFactory.TokenKind k) internal pure returns (string[] memory) {
        return kindModuleNames(uint8(k));
    }

    function _modulesOf(OpenFactory f, IOpenFactory.TokenKind k) internal view returns (address[] memory) {
        return ITokenModules(f.implementationOf(k, 1)).modules();
    }

    /// The env `DeployBase` publishes: NORMAL, both Zether kinds, the DEX.
    function test_envLibsEqualLinkClosure() public {
        address ska = new SmartKeyAccountFactory(ZUID).IMPLEMENTATION();
        DeployHarness h = new DeployHarness();
        (OpenFactory f,) = h.deploy(ZUID, true, ska);
        _assertEnvIsClosure(
            "DeployBase NONE", "NormalToken", _mods(NORMAL), _modulesOf(f, NORMAL), f.tokenEnvOf(NORMAL, 1)
        );
        IOpenFactory.TokenKind z = IOpenFactory.TokenKind.NORMAL_ZETHER;
        _assertEnvIsClosure(
            "DeployBase NORMAL_ZETHER", "NormalZetherToken", _mods(z), _modulesOf(f, z), f.tokenEnvOf(z, 1)
        );
        z = IOpenFactory.TokenKind.WRAPPED_ZETHER;
        _assertEnvIsClosure(
            "DeployBase WRAPPED_ZETHER", "WrappedZetherToken", _mods(z), _modulesOf(f, z), f.tokenEnvOf(z, 1)
        );
        _assertEnvIsClosure(
            "DeployBase DEX", "SCaaSDex", _dexMods(), ITokenModules(f.dexImplementationOf(1)).modules(), f.dexEnvOf(1)
        );
    }

    /// The env the fixtures build (`closureLibs`), every token kind. A test of its own: with the one above it passed `gas_limit`, by the
    /// artifacts both read into one call's memory.
    function test_envLibsEqualLinkClosure_fixtures() public {
        // plan T27: the regulated kinds 9 and 13 (their base kind's closure and `RegulatedLib`); T28: kind 8; T31: kind 12
        string[14] memory impls = [
            "NormalToken",
            "WrappedToken",
            "NormalZetherToken",
            "WrappedZetherToken",
            "NormalPqzToken",
            "WrappedPqzToken",
            "",
            "",
            "NormalRegulatedToken",
            "WrappedRegulatedToken",
            "",
            "",
            "NormalPqzRegulatedToken",
            "WrappedPqzRegulatedToken"
        ];
        for (uint8 k; k < 14; ++k) {
            if (bytes(impls[k]).length == 0) continue;
            IFactoryToken.Env memory e;
            e.libs = closureLibs(IOpenFactory.TokenKind(k));
            e.libCodeHashes = new bytes32[](e.libs.length);
            for (uint256 i; i < e.libs.length; ++i) {
                e.libCodeHashes[i] = e.libs[i].codehash;
            }
            _assertEnvIsClosure(impls[k], impls[k], _mods(IOpenFactory.TokenKind(k)), new address[](0), e);
        }
    }

    /// Plan T33 (regulated-kinds spec §6.1): every regulated kind's env equals its implementation's link closure with
    /// `RegulatedLib` in it, its code hash in `libCodeHashes`: the envs `DeployBase` publishes (8, 9 by `DEPLOY_REGULATED`,
    /// 10, 11 by `DEPLOY_ZETHER`) and `closureLibs` for all six (12, 13 are `script/pqz/e2e.py`'s, its self-test checks them).
    function test_linkClosureWithRegulatedLib() public {
        DeployHarness h = new DeployHarness();
        h.setRegulated(true);
        h.setComplianceAdmin(address(this));
        (OpenFactory f,) = h.deploy(ZUID, true, new SmartKeyAccountFactory(ZUID).IMPLEMENTATION());
        string[6] memory impls = [
            "NormalRegulatedToken",
            "WrappedRegulatedToken",
            "NormalZetherRegulatedToken",
            "WrappedZetherRegulatedToken",
            "NormalPqzRegulatedToken",
            "WrappedPqzRegulatedToken"
        ];
        for (uint8 i; i < 6; ++i) {
            IOpenFactory.TokenKind k = IOpenFactory.TokenKind(8 + i);
            IFactoryToken.Env memory e;
            address[] memory ms;
            if (i < 4) (e, ms) = (f.tokenEnvOf(k, 1), _modulesOf(f, k));
            else (e.libs, e.libCodeHashes) = (closureLibs(k), _pins(closureLibs(k)));
            _assertEnvIsClosure(impls[i], impls[i], _mods(k), ms, e);
            bool lib;
            for (uint256 j; j < e.libs.length; ++j) {
                lib =
                    lib || (e.libs[j] == address(RegulatedLib) && e.libCodeHashes[j] == address(RegulatedLib).codehash);
            }
            assertTrue(lib, string.concat(impls[i], ": RegulatedLib and its code hash"));
        }
    }

    /// pqz-pool L2 Task 27 (PQP-0004, the release pin): `DeployBase`'s release of kinds 4, 5, 12, 13 (the pool schedule in
    /// force where the set has a pool; kind 5 by the continuation once a key is on the line) pins the release closure,
    /// the six pool libraries and both hash libraries among it, each with its code hash, the modules (module O last)
    /// after them; each hash library one deployment per set, the same address in the four kinds' envs.
    function test_closure_poolRelease_kinds_4_5_12_13() public {
        DeployHarness h = new DeployHarness();
        h.setRegulated(true);
        h.setComplianceAdmin(address(this));
        h.setPqz(true, address(new PqzKeyVerifierStandIn()));
        h.forcePq(true);
        vm.mockCall(PqzSafety.PQZ, hex"0600000000", abi.encode(PqzSafety.SELFTEST));
        Catalogue.PoolSchedule memory was = Catalogue.poolScheduleOn();
        (OpenFactory f, string memory json) = h.deploy(ZUID, false, new SmartKeyAccountFactory(ZUID).IMPLEMENTATION());
        address reg = vm.parseJsonAddress(json, ".ua_registry");
        vm.mockCall(reg, abi.encodeCall(IUARegistry.uaCount, (UAKinds.PQZ_MLWE)), abi.encode(uint256(1)));
        h.continuePqz(f, ZUID); // kind 5 at a set with a pool (a fresh line holds no key)
        Catalogue.poolScheduleOff(was);
        string[4] memory impls =
            ["NormalPqzToken", "WrappedPqzToken", "NormalPqzRegulatedToken", "WrappedPqzRegulatedToken"];
        uint8[4] memory ks = [4, 5, 12, 13];
        address[8] memory pool = [
            address(PqzPoolInitLib),
            address(PqzPoolDepositLib),
            address(PqzPoolWithdrawLib),
            address(PqzPoolExitLib),
            address(PqzPoolViewLib),
            address(PqzPoolStmtLib),
            address(PqzPoolHashMds),
            address(PqzPoolHashP2)
        ];
        for (uint256 i; i < 4; ++i) {
            IOpenFactory.TokenKind k = IOpenFactory.TokenKind(ks[i]);
            IFactoryToken.Env memory e = f.tokenEnvOf(k, 1);
            address[] memory ms = _modulesOf(f, k);
            _assertEnvIsClosure(impls[i], impls[i], _mods(k), ms, e);
            string[] memory names_ = _mods(k);
            assertTrue(_endsWith(names_[names_.length - 1], "O"), string.concat(impls[i], ": module O last"));
            for (uint256 p; p < 8; ++p) {
                // at the set without a pool the two hash libraries are the same code, one address, in the env twice
                uint256 same;
                for (uint256 q; q < 8; ++q) {
                    if (pool[q] == pool[p]) ++same;
                }
                uint256 n;
                for (uint256 j; j < e.libs.length; ++j) {
                    if (e.libs[j] == pool[p]) {
                        ++n;
                        assertEq(e.libCodeHashes[j], pool[p].codehash, "the pool library's code hash");
                    }
                }
                assertEq(n, same, string.concat(impls[i], ": each pool library pinned once, index ", vm.toString(p)));
            }
        }
        assertGt(address(PqzPoolHashMds).code.length, 0, "the hash library deployed");
        assertGt(address(PqzPoolHashP2).code.length, 0, "the hash library deployed");
    }

    function _endsWith(string memory s, string memory t) internal pure returns (bool) {
        bytes memory a = bytes(s);
        bytes memory b = bytes(t);
        if (b.length > a.length) return false;
        for (uint256 i; i < b.length; ++i) {
            if (a[a.length - b.length + i] != b[i]) return false;
        }
        return true;
    }

    function _pins(address[] memory libs) internal view returns (bytes32[] memory h) {
        h = new bytes32[](libs.length);
        for (uint256 i; i < libs.length; ++i) {
            h[i] = libs[i].codehash;
        }
    }

    /// typed-signing R2, T66b 3.1b: the registry's link closure is `UARegistryCoreLib` and `UARegistryAuxLib` (1 -> 2); T66b 3.1c:
    /// the auxiliary library links the core (its shared helpers, by a nested DELEGATECALL), the core links nothing. Owner
    /// 2026-11-19 (the split, candidate (2)): + `UARegistryRegLib` (2 -> 3), which links the core (the step-6 PoP); the
    /// auxiliary library links both (1 -> 2). Owner 2026-12-06 (plan 2026-12-05-pqz-anonymity-l2 Task 25-0): + `UARegistryPayLib`
    /// (3 -> 4), which links nothing (its one CoreLib helper is `internal`); Task 25a (ZAP-0054): it links the core (0 -> 1),
    /// `setPaymentKemKey`'s signature check by `UARegistryCoreLib.portableOk`, one nested DELEGATECALL as the registration
    /// library's (the registry's closure unchanged: the core is in it). The deployed registry
    /// (through `DeployBase`, CREATE2) holds exactly two DELEGATECALLs, `_lib`'s (to either library, by the entry) and (T66b R-1)
    /// `_libRaw`'s (1 -> 2), and both targets are in its code.
    /// zether-pool L2 Task 9 (ZAP-0009, controller call 2): the pool verifier set links the release key libraries, the
    /// dispatcher and its three parts (ZAP-0009: at least two), and nothing else; each part links nothing.
    function test_poolVerifierClosure() public view {
        string[] memory c = _closure("ZetherPoolVerifier", new string[](0));
        assertEq(c.length, 4, "the pool verifier set's closure");
        assertEq(_addr(c[0]), address(ZetherPoolKeys), c[0]);
        assertEq(_addr(c[1]), address(ZetherPoolKeysPart0), c[1]);
        assertEq(_addr(c[2]), address(ZetherPoolKeysPart1), c[2]);
        assertEq(_addr(c[3]), address(ZetherPoolKeysPart2), c[3]);
        for (uint256 i = 1; i < 4; ++i) {
            assertEq(_closure(c[i], new string[](0)).length, 0, string.concat(c[i], " links nothing"));
        }
    }

    function test_registryClosure() public {
        string[] memory c = _closure("UARegistry", new string[](0));
        address[] memory want = registryClosureLibs();
        assertEq(c.length, want.length, "number of libraries");
        for (uint256 i; i < c.length; ++i) {
            assertEq(_addr(c[i]), want[i], c[i]);
        }
        assertEq(_closure("UARegistryCoreLib", new string[](0)).length, 0, "UARegistryCoreLib links nothing");
        string[] memory aux = _closure("UARegistryAuxLib", new string[](0));
        assertEq(aux.length, 2, "UARegistryAuxLib links two libraries");
        assertEq(_addr(aux[0]), address(UARegistryCoreLib), "UARegistryAuxLib links the core");
        assertEq(_addr(aux[1]), address(UARegistryRegLib), "UARegistryAuxLib links the registration library");
        assertTrue(
            _holds(address(UARegistryAuxLib).code, address(UARegistryCoreLib)), "the core is in the auxiliary code"
        );
        assertTrue(
            _holds(address(UARegistryAuxLib).code, address(UARegistryRegLib)),
            "the registration library is in the auxiliary code"
        );
        string[] memory rg = _closure("UARegistryRegLib", new string[](0));
        assertEq(rg.length, 1, "UARegistryRegLib links one library");
        assertEq(_addr(rg[0]), address(UARegistryCoreLib), "UARegistryRegLib links the core");
        assertTrue(
            _holds(address(UARegistryRegLib).code, address(UARegistryCoreLib)), "the core is in the registration code"
        );
        string[] memory pay = _closure("UARegistryPayLib", new string[](0));
        assertEq(pay.length, 1, "UARegistryPayLib links one library");
        assertEq(_addr(pay[0]), address(UARegistryCoreLib), "UARegistryPayLib links the core");
        assertTrue(
            _holds(address(UARegistryPayLib).code, address(UARegistryCoreLib)), "the core is in the payment code"
        );

        DeployHarness h = new DeployHarness();
        (, string memory json) = h.deploy(ZUID, false, new SmartKeyAccountFactory(ZUID).IMPLEMENTATION());
        address reg = vm.parseJsonAddress(json, ".ua_registry");
        assertEq(vm.parseJsonAddress(json, ".ua_registry_aux_lib"), want[0]);
        assertEq(vm.parseJsonAddress(json, ".ua_registry_core_lib"), want[1]);
        assertEq(vm.parseJsonAddress(json, ".ua_registry_reg_lib"), want[2]);
        assertEq(vm.parseJsonAddress(json, ".ua_registry_pay_lib"), want[3]);
        (uint256 delegates, bool destruct, bool callcode) = _walk(reg.code);
        assertEq(delegates, 2, "UARegistry: DELEGATECALL count");
        assertFalse(destruct, "UARegistry: SELFDESTRUCT");
        assertFalse(callcode, "UARegistry: CALLCODE");
        assertTrue(_holds(reg.code, want[0]), "the auxiliary library is in the code");
        assertTrue(_holds(reg.code, want[1]), "the core library is in the code");
        assertTrue(_holds(reg.code, want[2]), "the registration library is in the code");
        assertTrue(_holds(reg.code, want[3]), "the fourth library is in the code");
    }

    /// `code` holds the 20 bytes of `a`.
    function _holds(bytes memory code, address a) internal pure returns (bool) {
        for (uint256 i; i + 20 <= code.length; ++i) {
            bool m = true;
            for (uint256 j; j < 20 && m; ++j) {
                m = code[i + j] == bytes20(a)[j];
            }
            if (m) return true;
        }
        return false;
    }

    /// R6: over every library of every closure, PUSH data skipped, from the start to the last `INVALID` (solc puts its
    /// trailing data and the CBOR metadata after it): no SELFDESTRUCT (0xff), no CALLCODE (0xf2); DELEGATECALL (0xf4)
    /// only in `MtxPipelineLib` (exactly 2, -> `HederaLib`), in `WrappedLib` (exactly 1, -> `GovernanceLib`, its own link
    /// reference), in `ZetherWrappedLib` (exactly 2, -> `WrappedLib`, `ZetherLib`, its init: size lever 1, owner 2026-11-01),
    /// in `PqzWrappedLib` (exactly 2, -> `WrappedLib`, `PqzStateLib`, the same) and in `RegulatedLib` (exactly 1, ->
    /// `GovernanceLib.useLimited`, plan T28) and in `UARegistryAuxLib` (exactly 1, -> `UARegistryCoreLib`'s shared helpers,
    /// T66b 3.1c, owner 2026-11-09, and since owner 2026-11-19 `UARegistryRegLib`'s, the same site) and in `UARegistryRegLib`
    /// (exactly 1, -> `UARegistryCoreLib.portableOk`, owner 2026-11-19) and in `UARegistryPayLib` (exactly 1, -> the same,
    /// plan 2026-12-05-pqz-anonymity-l2 Task 25a: 0 -> 1) and none in `ZetherLib` (1 -> 0: module A calls
    /// `ZetherPoolLib.init` itself, the second auditor's room) and in `ZetherPoolLib` (exactly 7, -> `PoseidonBls.hash2` and `PoseidonBls.rootOf`, external: the
    /// public deposit's leaf and the association leaf, reached since zether-pool L2 Task 17: 0 -> 4; `poolExclude`'s
    /// `_assocZero`, its leaf's `hash2` and the two `rootOf` of the old and the zeroed path, Task 24: 4 -> 7) and in
    /// `ZetherPoolSpendLib` (exactly 1, -> `PoseidonBls.hash2`: the change leaf's insert, `ZetherPoolLib._insert`
    /// compiled in; the split by flow, controller call 32: new, 1; `ZetherPoolLib` stays 7, its deposits insert by the
    /// same site) and in `PqzStateLib` (exactly 1, -> `PqzPoolInitLib.resolve`, the pool's resolution at `initialize`, its
    /// link reference; pqz-pool L2 Task 6: 0 -> 1) and in `PqzPoolDepositLib` (exactly 1, -> `PqzPoolStmtLib.noteIn`, step 2's
    /// statement, its link reference; pqz-pool L2 Task 11: 0 -> 1) and in `PqzPoolTaxLib` (exactly 2, -> `ConfTaxLib`'s
    /// `requireLive` and `requireTerms`, its link reference; pqz-tax PC4). CTR-GOV-0037 (the verdict's check and the named
    /// auditor's checks in linked libraries, each its own link reference): `PqzAuditorLib` new, 1 (-> `GovernanceLib.useLimited`);
    /// `PqzBurnLib` 0 -> 1 and `PqzPoolDepositLib` 1 -> 2 (-> `PqzPoolStmtLib.requireVerdict`); `PqzTransferLib`, `PqzTaxLib`
    /// and `PqzViewLib` 0 -> 2 (-> `PqzPoolStmtLib` as before, -> `PqzAuditorLib.landing`). PFS-0011 (payment from state B2,
    /// 422e03b0d; `ConfTaxLib.versionsNow`, its link reference, one site each): `ZetherTaxLib` and `ZetherPoolTaxLib` 5 -> 6,
    /// `PqzTaxLib` 2 -> 3. The second auditor's room (SAU-0037), views that left module R of kinds 12 and 13:
    /// `PqzTaxLib` 3 -> 6 (-> `ConfTaxLib.requireTerms`, `minAmt`, `feeFloors`, one site each).
    function test_libraryOpcodes() public view {
        for (uint256 n; n < names.length; ++n) {
            string memory name = names[n];
            bytes memory code = _deployedCode(name);
            (uint256 delegates, bool destruct, bool callcode) = _walk(code);
            assertFalse(destruct, string.concat(name, ": SELFDESTRUCT"));
            assertFalse(callcode, string.concat(name, ": CALLCODE"));
            bytes32 h = keccak256(bytes(name));
            // WrappedLib: `GovernanceLib.init` and, since B-26, `GovernanceUse.use`'s one call to `useLimited` (1 -> 2).
            // RegulatedLib: plan T28's bodies inline `GovernanceUse.use`, whose one call to `GovernanceLib.useLimited` is
            // its only DELEGATECALL (0 -> 1; its link reference, already in every regulated kind's closure); round 3s:
            // `setList` checks the role as `use` does without its feature test, its own `useLimited` call (1 -> 2)
            // ConfTaxLib (PTX-0006): `GovernanceUse.use`'s one call to `useLimited`
            // ZetherAuditorLib (ABS-0003): `GovernanceUse.use`'s one call to `useLimited`; FaceLedgerLib, GovernanceRouterLib, WrapLimitsHashLib: none
            // ZetherTaxLib (ZTX-0025): its one call to `ZetherLib.validateEnv` and five to `ConfTaxLib` (1 -> 5; B2: 5 -> 6)
            // ZetherPoolTaxLib (ZPX-0011): its six calls to linked libraries (B2: 5 -> 6), everything else inlined
            // The second auditor (SAU-0060), each call site its link reference: `ZetherSecondAuditorLib` 1 (its verifier),
            // `ZetherSecondAuditorTaxLib` 6 (its verifier, five to `ConfTaxLib` as the twin), `ZetherPoolSecondAuditorLib` 2 (its
            // verifier, `PoseidonBls`), `ZetherPoolSecondAuditorTaxLib` 3 (its verifier, `PoseidonBls`, `ConfTaxLib`); the three
            // verifiers' libraries none; `PqzSecondAuditorViewLib` none; `PqzSecondAuditorLib` 2, as `PqzTransferLib` (the verdict's check and
            // the named auditor's landing); `PqzSecondAuditorTaxLib` 4 (those two, `ConfTaxLib.requireTerms` and `versionsNow`);
            // `PqzPoolSecondAuditorLib` 2, `PqzPoolSecondAuditorTaxLib` 3
            // ZetherPoolKeys (zether-pool L2 Task 9): its calls to the three part libraries' `key`, one DELEGATECALL site
            uint256 want = h == keccak256("ZetherPoolLib")
                ? 7
                : h == keccak256("MtxPipelineLib") || h == keccak256("ZetherWrappedLib")
                    || h == keccak256("PqzWrappedLib") || h == keccak256("WrappedLib") || h == keccak256("RegulatedLib")
                    || h == keccak256("PqzPoolTaxLib") || h == keccak256("PqzPoolDepositLib")
                    || h == keccak256("PqzTransferLib") || h == keccak256("PqzViewLib")
                    || h == keccak256("ZetherPoolSecondAuditorLib") || h == keccak256("PqzSecondAuditorLib")
                    || h == keccak256("PqzPoolSecondAuditorLib")
                    ? 2
                    : h == keccak256("UARegistryAuxLib") || h == keccak256("UARegistryRegLib")
                        || h == keccak256("ZetherPoolKeys") || h == keccak256("UARegistryPayLib")
                        || h == keccak256("ZetherPoolSpendLib") || h == keccak256("PqzStateLib")
                        || h == keccak256("PqzAuditorLib") || h == keccak256("ConfTaxLib")
                        || h == keccak256("PqzBurnLib") || h == keccak256("ZetherAuditorLib")
                        || h == keccak256("ZetherSecondAuditorLib")
                        ? 1
                        : h == keccak256("ZetherTaxLib") || h == keccak256("ZetherPoolTaxLib")
                            || h == keccak256("ZetherSecondAuditorTaxLib") || h == keccak256("PqzTaxLib")
                            ? 6
                            : h == keccak256("PqzSecondAuditorTaxLib")
                                ? 4
                                : h == keccak256("ZetherPoolSecondAuditorTaxLib")
                                    || h == keccak256("PqzPoolSecondAuditorTaxLib")
                                    ? 3
                                    : 0;
            assertEq(delegates, want, string.concat(name, ": DELEGATECALL count"));
        }
    }

    /// PWR-0018 obligation 2: `OpenFactoryLib` (the factory's own library, in no release's closure) creates, writes the
    /// factory's index and emits since the creation engine moved into it, and still holds no SELFDESTRUCT, no CALLCODE
    /// and no DELEGATECALL of its own (the same scan as above, on its deployed code).
    function test_openFactoryLibOpcodes() public view {
        (uint256 delegates, bool destruct, bool callcode) = _walk(address(OpenFactoryLib).code);
        assertFalse(destruct, "OpenFactoryLib: SELFDESTRUCT");
        assertFalse(callcode, "OpenFactoryLib: CALLCODE");
        assertEq(delegates, 0, "OpenFactoryLib: DELEGATECALL count");
    }

    /// T66b §4.5 (M5), the opcode scan of every body module of every kind and of the DEX's D, on the deployed code
    /// (modules deployed here for a stand-in factory; the regulated kinds with `regArgs()`): no SELFDESTRUCT, no CALLCODE;
    /// the DELEGATECALL count is the module's pin in `module-opcodes.json`, and every value each DELEGATECALL's target can take,
    /// the stack followed through the whole control flow (`DelegateScan`), is a library of the kind's closure, but for as many
    /// sites as the pin's second figure (0 on every module), with no jump left unread and no counted site unreached. Four
    /// tests: the walks of all modules together pass the gas limit of one.
    function test_moduleOpcodes_kind0() public {
        _scanKind(0);
    }

    function test_moduleOpcodes_kind1() public {
        _scanKind(1);
    }

    function test_moduleOpcodes_kind2() public {
        _scanKind(2);
    }

    function test_moduleOpcodes_kind3() public {
        _scanKind(3);
    }

    function test_moduleOpcodes_kind4() public {
        _scanKind(4);
    }

    function test_moduleOpcodes_kind5() public {
        _scanKind(5);
    }

    function test_moduleOpcodes_kind8() public {
        _scanKind(8);
    }

    function test_moduleOpcodes_kind9() public {
        _scanKind(9);
    }

    function test_moduleOpcodes_kind10() public {
        _scanKind(10);
    }

    function test_moduleOpcodes_kind11() public {
        _scanKind(11);
    }

    function test_moduleOpcodes_kind12() public {
        _scanKind(12);
    }

    function test_moduleOpcodes_kind13() public {
        _scanKind(13);
    }

    function test_moduleOpcodes_dex() public {
        string memory pins = vm.readFile("test/v2/module-opcodes.json");
        (address[] memory d,) = deployDexModules(address(0xFAC));
        address[] memory dl = dexClosureLibs();
        this.scanModule("SCaaSDexGovernanceModule", d[0].code, dl, pins);
        this.scanModule("SCaaSDexLiquidityModule", d[1].code, dl, pins);
    }

    /// Every pinned module is one of those the tests above scan (one test a kind: the walk is dear).
    function test_moduleOpcodes_everyPin() public view {
        uint256 n = 2; // the DEX's
        for (uint8 k; k < 14; ++k) {
            if (k != 6 && k != 7) n += kindModuleNames(k).length;
        }
        assertEq(n, vm.parseJsonKeys(vm.readFile("test/v2/module-opcodes.json"), ".").length - 1);
    }

    function _scanKind(uint8 k) internal {
        string memory pins = vm.readFile("test/v2/module-opcodes.json");
        (address[] memory ms,) = deployKindModules(k, address(0xFAC), k >= 8 ? regArgs() : bytes(""));
        string[] memory n = kindModuleNames(k);
        for (uint256 i; i < ms.length; ++i) {
            this.scanModule(vm.split(n[i], ":")[1], ms[i].code, closureLibs(IOpenFactory.TokenKind(k)), pins);
        }
    }

    /// @dev Its own call frame (`this.`): the walk's memory leaves with it.
    function scanModule(string memory name, bytes memory c, address[] memory closure, string memory pins)
        external
        pure
    {
        (uint256 delegates, bool destruct, bool callcode) = _walk(c);
        assertFalse(destruct, string.concat(name, ": SELFDESTRUCT"));
        assertFalse(callcode, string.concat(name, ": CALLCODE"));
        uint256[] memory want = vm.parseJsonUintArray(pins, string.concat(".", name));
        assertEq(delegates, want[0], string.concat(name, ": DELEGATECALL count"));
        (uint256 sites, uint256 refused, uint256 unread) = DelegateScan.scan(c, closure);
        assertEq(unread, 0, string.concat(name, ": the scan did not read the code to its end"));
        assertEq(sites, delegates, string.concat(name, ": DELEGATECALLs reached"));
        assertEq(refused, want[1], string.concat(name, ": DELEGATECALLs with a target outside the closure"));
    }

    /// The scan's controls on one shared call site: two closure libraries as its targets pass; one of them outside the closure
    /// on one branch is refused; a target that is an argument (the form module A's pool init does not take) is refused; a jump
    /// to a run-time word is not read as a pass.
    function test_delegateScanControls() public {
        address[] memory both = new address[](2);
        (both[0], both[1]) = (address(HederaLib), address(TradeLib));
        bytes memory c = address(new SharedSite()).code;
        (uint256 linear,,) = _walk(c);
        assertEq(linear, 1, "one shared site");
        (uint256 sites, uint256 refused, uint256 unread) = DelegateScan.scan(c, both);
        assertEq(sites, 1);
        assertEq(refused, 0, "both branches in the closure");
        assertEq(unread, 0);
        for (uint256 i; i < 2; ++i) {
            address[] memory one = new address[](1);
            one[0] = both[i];
            (, refused, unread) = DelegateScan.scan(c, one);
            assertEq(refused, 1, "one branch outside the closure");
            assertEq(unread, 0);
        }
        (sites, refused, unread) = DelegateScan.scan(address(new ArgumentSite()).code, both);
        assertEq(sites, 1);
        assertEq(refused, 1, "an argument as the target");
        assertEq(unread, 0);
        // PUSH0 SLOAD JUMP INVALID, then an empty metadata map and its length
        (sites, refused, unread) = DelegateScan.scan(hex"5f5456fea00001", both);
        assertEq(unread, 1, "a jump to a word of storage");
        // CALLDATASIZE DUP1 ISZERO PUSH2 JUMPI, then on each branch a DELEGATECALL to a run-time word
        (sites, refused, unread) =
            DelegateScan.scan(hex"368015610010575f5f5f5f365af400fe5b5f5f5f5f365af400a00001", both);
        assertEq(sites, 2, "both branches of a test for zero");
        assertEq(refused, 2);
        assertEq(unread, 0);
    }

    function _deployedCode(string memory name) internal view returns (bytes memory c) {
        // the code deployed at the library's address in this test, not the artifact's `deployedBytecode`: the deployed
        // copy has the library's `address(this)` call-guard immutable filled in, so it is the code that actually runs
        c = _addr(name).code;
    }

    /// The index of `tag`'s first occurrence in `c[0:end]`, else `end`.
    function _before(bytes memory c, uint256 end, bytes memory tag) internal pure returns (uint256) {
        // an empty tag cuts nothing (`PqzPoolPerm*.Z` is `hex""` at a set without a pool, n2816-kmax65536)
        if (tag.length == 0) return end;
        for (uint256 i; i + tag.length <= end; ++i) {
            uint256 k;
            while (k < tag.length && c[i + k] == tag[k]) ++k;
            if (k == tag.length) return i;
        }
        return end;
    }

    function _walk(bytes memory c) internal pure returns (uint256 delegates, bool destruct, bool callcode) {
        uint256 end = c.length;
        // cut the CBOR metadata first (its length is the last two bytes): its hash bytes can hold 0xfe / 0xff (T8: the
        // `PqzStateLib` hash did after the `debit_min_gas` re-pin, which put a false SELFDESTRUCT before the last 0xfe)
        uint256 mlen = (uint256(uint8(c[end - 2])) << 8) | uint8(c[end - 1]);
        require(
            end >= mlen + 2 && uint8(c[end - 2 - mlen]) >= 0xa1 && uint8(c[end - 2 - mlen]) <= 0xa3,
            "no CBOR metadata trailer"
        );
        end -= 2 + mlen;
        // a key library's data (zether-pool L2 Task 9): its keys' preimages, each from ZAP-0009's tag, follow the code; their
        // bytes hold 0xfe / 0xff, so the code ends before the first tag
        end = _before(c, end, "SCAAS-ZETHER-POOL-KEY-PLONK-V1");
        // `ZetherPoolLib`'s data (Task 14): `H_pool`'s hash-to-curve DST, the store slot and the BLS12-381 modulus `p`
        // follow the code; `p`'s bytes hold 0xfe / 0xff, so the code ends before the DST
        end = _before(c, end, "SCAAS-ZETHER-POOL-SINK-V1");
        // `ZetherPoolTaxLib`'s data (ZPX-0013): the store's counters slot then BLS12-381's `r`, whose bytes hold 0xfe / 0xff
        end = _before(c, end, abi.encode(uint256(ZetherPoolStore.SLOT) + 5, ZetherPoolTypes.R));
        // the second auditor's verifiers' data (SAU-0010, SAU-0014): `ZetherFold`'s digest of `O` then `r`, as above
        end = _before(c, end, abi.encode(ZetherFold.O, ZetherPoolTypes.R));
        // pqz-pool L2 Task 7: the pool's empty-subtree tables (`PqzPoolPerm*.Z`, 2,112 B each) are data after the code
        // (`PqzPoolInitLib` pushes `z_32`), and their bytes hold 0xfe / 0xff: cut at the first exact copy of either
        end = _before(c, end, PqzPoolPermMds.Z);
        end = _before(c, end, PqzPoolPermP2.Z);
        // cut at the last 0xfe: assumes solc ends the runtime code with INVALID, then its data and the CBOR metadata
        while (end > 0 && c[end - 1] != 0xfe) --end;
        for (uint256 i; i < end; ++i) {
            uint8 op = uint8(c[i]);
            if (op >= 0x60 && op <= 0x7f) i += op - 0x5f;
            else if (op == 0xf4) ++delegates;
            else if (op == 0xff) destruct = true;
            else if (op == 0xf2) callcode = true;
        }
    }
}
