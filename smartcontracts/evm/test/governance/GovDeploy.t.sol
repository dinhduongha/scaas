// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {sizeBaseline} from "../../script/SizeBaseline.sol";
import {dexArgs, kindArgs, deployKindModules} from "../../script/KindModules.sol";
import {envClosure} from "../helpers/ProbeModules.sol";

import {Test, Vm} from "forge-std/Test.sol";
import {DeployHarness} from "../helpers/DeployHarness.sol";
import {Create2Probe} from "../zether/ZetherDeploy.t.sol";
import {OpenFactory} from "../../src/factory/OpenFactory.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {GovernanceRouter} from "../../src/governance/GovernanceRouter.sol";
import {GovernanceBase} from "../../src/governance/GovernanceBase.sol";
import {SmartKeyAccountFactory} from "../../src/account/SmartKeyAccountFactory.sol";
import {NormalToken} from "../../src/metatx/NormalToken.sol";
import {WrappedToken} from "../../src/metatx/WrappedToken.sol";
import {NormalZetherToken} from "../../src/zether/NormalZetherToken.sol";
import {WrappedZetherToken} from "../../src/zether/WrappedZetherToken.sol";
import {NormalPqzToken} from "../../src/pqz/NormalPqzToken.sol";
import {WrappedPqzToken} from "../../src/pqz/WrappedPqzToken.sol";
import {NormalRegulatedToken} from "../../src/regulated/NormalRegulatedToken.sol";
import {WrappedRegulatedToken} from "../../src/regulated/WrappedRegulatedToken.sol";
import {WrappedPqzRegulatedToken} from "../../src/regulated/WrappedPqzRegulatedToken.sol";
import {NormalPqzRegulatedToken} from "../../src/regulated/NormalPqzRegulatedToken.sol";
import {NormalZetherRegulatedToken} from "../../src/regulated/NormalZetherRegulatedToken.sol";
import {WrappedZetherRegulatedToken} from "../../src/regulated/WrappedZetherRegulatedToken.sol";
import {SCaaSDex} from "../../src/dex/SCaaSDex.sol";
import {PqChat} from "../../src/pqchat/PqChat.sol";
import {IPqChat} from "../../src/pqchat/IPqChat.sol";
import {PqChatLib} from "../../src/pqchat/PqChatLib.sol";
import {PqVault} from "../../src/pqvault/PqVault.sol";
import {IPqVault} from "../../src/pqvault/IPqVault.sol";
import {GovernanceLib} from "../../src/governance/GovernanceLib.sol";
import {TradeLib} from "../../src/trade/TradeLib.sol";
import {RelayFeeRouter} from "../../src/metatx/RelayFeeRouter.sol";
import {Catalogue, plainEnv, pinned, withModules, closureLibs, regArgs} from "../helpers/Catalogue.sol";
import {ComplianceRegistry} from "../../src/regulated/ComplianceRegistry.sol";
import {IComplianceRegistry} from "../../src/regulated/IComplianceRegistry.sol";
import {IRegulatedToken} from "../../src/regulated/IRegulatedToken.sol";
import {ZetherTaxLib} from "../../src/zether/ZetherTaxLib.sol";
import {IZetherPoolTaxVerifier} from "../../src/zether/pool/ZetherPoolTaxVerifier.sol";
import {IZetherTaxVerifier} from "../../src/zether/ZetherTaxVerifier.sol";
import {RegulatedLib} from "../../src/regulated/RegulatedLib.sol";
import {ISCaaSDex} from "../../src/dex/ISCaaSDex.sol";
import {GovernanceBits} from "../../src/governance/GovernanceBits.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {nid} from "../helpers/Ids.sol";
import {ZUID} from "../zether/helpers/ZetherFixture.sol";
import {ZetherDisclosure} from "../../src/zether/ZetherDisclosure.sol";
import {
    ZetherInnerProductVerifierBls12381,
    ZetherTransferVerifierBls12381,
    ZetherBurnVerifierBls12381
} from "../../src/zether/ZetherVerifier.sol";
import {EnvKit} from "../helpers/EnvKit.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {PqzSafety} from "../../src/pqz/PqzSafety.sol";
import {PqzSet} from "../../src/pqz/PqzSet.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {PublishGuard} from "../../script/pqz/PublishGuard.sol";

/// The getters `DeployBase` checks on `PQZ_KEY_VERIFIER` (a real one needs the chain's PQZ precompile in its constructor).
contract PqzKeyVerifierStandIn {
    address public constant PRECOMPILE = PqzSafety.PQZ;
    bytes32 public constant PROOF_SYSTEM_ID = PqzSafety.PQZL_ID;
}

/// @notice Plan T16 (CTR-GOV-0019, GD-12; spec S0, S8, §12.10): every kind has a deploy path, the chain's `GovernanceRouter` is
///         deployed before the releases and gated, and every kind's release fits a 200 M block (the SCaaS testnet's,
///         NET-EVM-0006), by the deploy gate's formula and by forge's EIP-8037 figures. Forge gas is deterministic: no calibration.
contract GovDeployTest is Test {
    uint256 constant BLOCK = 200_000_000;
    uint256 constant TX_GAS_CAP = 1 << 24;
    address ska = new SmartKeyAccountFactory(ZUID).IMPLEMENTATION();
    address[] zdeps; // the Zether kinds' env deps: transfer, burn, inner-product verifier, disclosure (CTR-ZTH-0020)

    /// GD-12: `DEPLOY_WRAPPED` deploys the `WRAPPED` release (version 1, env 1, the kind's link closure pinned, on the UA
    /// registry and the router), gated by `chainUid()`, JSON `implementation_wrapped`; without it none.
    function test_deployWrappedPath() public {
        DeployHarness h = new DeployHarness();
        h.setWrapped(true);
        (OpenFactory f, string memory json) = h.deploy(ZUID, false, ska);
        address w = f.implementationOf(IOpenFactory.TokenKind.WRAPPED, 1);
        assertTrue(w.code.length != 0, "the release");
        assertEq(vm.parseJsonAddress(json, ".implementation_wrapped"), w);
        assertEq(WrappedToken(w).chainUid(), bytes32(0), "chain-neutral: a release carries no env");
        assertEq(f.chainUid(), ZUID, "the factory's, gated");
        assertTrue(f.tokenKindEnabled(IOpenFactory.TokenKind.WRAPPED), "the kind is on from the factory's start");
        IFactoryToken.Env memory e = envClosure(f.tokenEnvOf(IOpenFactory.TokenKind.WRAPPED, 1), w); // T66b: modules after it
        assertEq(
            keccak256(abi.encode(e.libs)),
            keccak256(abi.encode(closureLibs(IOpenFactory.TokenKind.WRAPPED))),
            "link closure"
        );
        for (uint256 i; i < e.libs.length; ++i) {
            assertEq(e.libCodeHashes[i], e.libs[i].codehash, "pinned");
        }
        assertEq(e.registry, vm.parseJsonAddress(json, ".ua_registry"));
        assertEq(f.govRouter(), vm.parseJsonAddress(json, ".governance_router"), "the factory's router");
        assertEq(
            GovernanceBase(w).GOV_ROUTER(), address(0), "the release's: none (every clone's env names the factory's)"
        );

        DeployHarness plain = new DeployHarness();
        (OpenFactory g,) = plain.deploy(ZUID, false, ska); // (the JSON object "deploy" is one per process: not read here)
        assertEq(g.latestTokenEnvVersion(IOpenFactory.TokenKind.WRAPPED), 0, "the default deploys no WRAPPED");
        assertEq(g.implementationOf(IOpenFactory.TokenKind.WRAPPED, 1), address(0), "no WRAPPED release");
    }

    /// Plan T27 (regulated-kinds spec §6.1): `DEPLOY_REGULATED` deploys the regulated releases (version 1, env 1, the base
    /// kind's closure and `RegulatedLib` pinned, on the UA registry and the router), gated by `chainUid()`; plan T28: kind 8
    /// beside 9 (JSON `implementation_normal_regulated`, `implementation_wrapped_regulated`), both kinds enabled; without it
    /// none.
    function test_deployRegulatedPath() public {
        DeployHarness h = new DeployHarness();
        h.setRegulated(true);
        h.setComplianceAdmin(address(this)); // T33: the registry needs its admin
        (OpenFactory f, string memory json) = h.deploy(ZUID, false, ska);
        IOpenFactory.TokenKind[2] memory ks =
            [IOpenFactory.TokenKind.NORMAL_REGULATED, IOpenFactory.TokenKind.WRAPPED_REGULATED];
        string[2] memory keys = [".implementation_normal_regulated", ".implementation_wrapped_regulated"];
        for (uint256 i; i < 2; ++i) {
            IOpenFactory.TokenKind k = ks[i];
            address w = f.implementationOf(k, 1);
            assertEq(WrappedRegulatedToken(payable(w)).kind(), 8 + i, "the release");
            assertEq(vm.parseJsonAddress(json, keys[i]), w);
            assertEq(WrappedRegulatedToken(payable(w)).chainUid(), bytes32(0), "a release carries no env");
            assertTrue(f.tokenKindEnabled(k), "enabled (T28)");
            assertEq(
                WrappedRegulatedToken(payable(w)).COMPLIANCE_REGISTRY_CODEHASH(),
                keccak256(type(ComplianceRegistry).runtimeCode),
                "the registry code pin in implArgs (T29)"
            );
            IFactoryToken.Env memory e = envClosure(f.tokenEnvOf(k, 1), w); // T66b: the body modules after the closure
            assertEq(keccak256(abi.encode(e.libs)), keccak256(abi.encode(closureLibs(k))), "link closure");
            for (uint256 j; j < e.libs.length; ++j) {
                assertEq(e.libCodeHashes[j], e.libs[j].codehash, "pinned");
            }
            assertEq(e.registry, vm.parseJsonAddress(json, ".ua_registry"));
            assertEq(f.govRouter(), vm.parseJsonAddress(json, ".governance_router"));
        }

        DeployHarness plain = new DeployHarness();
        (OpenFactory g,) = plain.deploy(ZUID, false, ska);
        assertEq(g.implementationOf(ks[0], 1), address(0), "the default deploys no regulated release");
        assertEq(g.implementationOf(ks[1], 1), address(0), "the default deploys no regulated release");
        assertFalse(g.tokenKindEnabled(ks[0]));
    }

    /// Plan 3c T92 (UA-7 D22, topics spec §11): `DEPLOY_PQCHAT` registers `PqChat` on the factory's generic path: the class
    /// env 1 of `(3, 0)` (the UA registry, `params[0]` the declared code limit), release 1 from the chain-neutral init code,
    /// the `(3, 0)` switch on, and with a notice period of 0 one instance owned by no UA (JSON `pqchat_implementation`,
    /// `pqchat_instance`), listed by `contractsPage(3, …)`; with a notice period the release waits and no instance is made;
    /// without the flag nothing of class 3.
    function test_deployPqChatPath() public {
        DeployHarness h = new DeployHarness();
        h.setPqChat(true);
        h.setNotice(0);
        (OpenFactory f, string memory json) = h.deploy(ZUID, false, ska);
        IOpenFactory.ReleaseId memory id = IOpenFactory.ReleaseId(3, 0, 1);
        IOpenFactory.ClassRelease memory r = f.classReleaseOf(id);
        assertEq(vm.parseJsonAddress(json, ".pqchat_implementation"), r.implementation);
        assertTrue(r.implementation.code.length != 0, "the release");
        assertEq(PqChat(r.implementation).owner(), bytes32(0), "an implementation: no owner");
        assertEq(r.initSelector, IPqChat.initialize.selector);
        assertEq(r.interfaceId, type(IPqChat).interfaceId);
        assertTrue(f.classKindEnabled(3, 0), "(3, 0) on");
        IFactoryToken.Env memory e = f.classEnvOf(3, 0, r.envVersion);
        assertEq(e.registry, vm.parseJsonAddress(json, ".ua_registry"));
        assertEq(uint256(e.params[0]), h.chainCodeLimit(), "params[0]: the declared code limit");
        address topics = vm.parseJsonAddress(json, ".pqchat_topics");
        address tree = vm.parseJsonAddress(json, ".pqchat_tree");
        address views = vm.parseJsonAddress(json, ".pqchat_tree_views");
        assertEq(e.libs.length, 5);
        {
            // CTR-CHAT-0032 (owner 2026-11-28): the linked library first (the release's link closure), then the modules
            address lib = vm.parseJsonAddress(json, ".pqchat_record_lib");
            assertEq(lib, address(PqChatLib), "the linked library");
            assertEq(e.libs[0], lib, "the linked library pinned in libs");
            assertEq(e.libCodeHashes[0], lib.codehash);
            assertTrue(_holds(r.implementation.code, abi.encodePacked(lib)), "the release links it");
        }
        assertEq(e.libs[1], topics, "the body module pinned in libs (CTR-TOK-30, 3C-D2)");
        assertEq(e.libCodeHashes[1], topics.codehash);
        assertEq(e.libs[2], tree, "the tree module pinned in libs (CTR-CHAT-26)");
        assertEq(e.libCodeHashes[2], tree.codehash);
        assertEq(e.libs[3], views, "the tree views module pinned in libs (owner 2026-11-24)");
        assertEq(e.libCodeHashes[3], views.codehash);
        {
            address members = vm.parseJsonAddress(json, ".pqchat_tree_members");
            assertEq(e.libs[4], members, "the tree exits module pinned in libs (owner 2026-11-24)");
            assertEq(e.libCodeHashes[4], members.codehash);
            assertEq(PqChat(r.implementation).modules()[3], members, "named in implArgs");
        }
        assertEq(PqChat(r.implementation).modules()[0], topics, "named in implArgs");
        assertEq(PqChat(r.implementation).modules()[1], tree, "named in implArgs");
        assertEq(PqChat(r.implementation).modules()[2], views, "named in implArgs");
        address inst = vm.parseJsonAddress(json, ".pqchat_instance");
        assertEq(IPqChat(inst).owner(), bytes32(0), "owned by no UA");
        (IOpenFactory.Created[] memory page, uint256 total) = f.contractsPage(3, 0, 8);
        assertEq(total, 1);
        assertEq(page[0].addr, inst);

        DeployHarness late = new DeployHarness();
        late.setPqChat(true);
        late.setNotice(1 days);
        (OpenFactory g,) = late.deploy(ZUID, false, ska); // (the JSON object "deploy" is one per process: not read here)
        assertTrue(g.classReleaseOf(id).implementation != address(0), "the release, waiting for its notice period");
        (, total) = g.contractsPage(3, 0, 8);
        assertEq(total, 0, "no instance before the notice period");

        DeployHarness plain = new DeployHarness();
        (OpenFactory p,) = plain.deploy(ZUID, false, ska);
        assertEq(p.classReleaseOf(id).implementation, address(0), "the default registers no PqChat");
        assertFalse(p.classKindEnabled(3, 0));
    }

    /// PqVault plan V7 (CTR-PQV-0002, CTR-PQV-0013): `DEPLOY_PQVAULT` registers `PqVault` on the factory's generic path: the class env
    /// 1 of `(4, 0)` (the UA registry, `params[0]` the declared code limit, no body module), release 1 from the chain-neutral init
    /// code with empty `implArgs`, the `(4, 0)` switch on, and with a notice period of 0 one instance owned by no UA (JSON
    /// `pqvault_implementation`, `pqvault_instance`), listed by `contractsPage(4, …)`; the release's code holds no SELFDESTRUCT,
    /// no CALLCODE and no DELEGATECALL (no caller-supplied target can exist); without the flag nothing of class 4.
    function test_deployPqVaultPath() public {
        DeployHarness h = new DeployHarness();
        h.setPqVault(true);
        h.setNotice(0);
        (OpenFactory f, string memory json) = h.deploy(ZUID, false, ska);
        IOpenFactory.ReleaseId memory id = IOpenFactory.ReleaseId(4, 0, 1);
        IOpenFactory.ClassRelease memory r = f.classReleaseOf(id);
        assertEq(vm.parseJsonAddress(json, ".pqvault_implementation"), r.implementation);
        assertTrue(r.implementation.code.length != 0, "the release");
        assertEq(PqVault(r.implementation).owner(), bytes32(0), "an implementation: no owner");
        assertEq(r.initSelector, IPqVault.initialize.selector);
        assertEq(r.interfaceId, type(IPqVault).interfaceId);
        assertTrue(f.classKindEnabled(4, 0), "(4, 0) on");
        IFactoryToken.Env memory e = f.classEnvOf(4, 0, r.envVersion);
        assertEq(e.registry, vm.parseJsonAddress(json, ".ua_registry"));
        assertEq(uint256(e.params[0]), h.chainCodeLimit(), "params[0]: the declared code limit");
        assertEq(e.libs.length, 0, "no body module");
        assertEq(PqVault(r.implementation).modules().length, 0);
        address inst = vm.parseJsonAddress(json, ".pqvault_instance");
        assertEq(IPqVault(inst).owner(), bytes32(0), "owned by no UA");
        assertEq(PqVault(inst).factoryInfo().contractClass, 4);
        (IOpenFactory.Created[] memory page, uint256 total) = f.contractsPage(4, 0, 8);
        assertEq(total, 1);
        assertEq(page[0].addr, inst);
        (uint256 selfdestructs, uint256 callcodes, uint256 delegatecalls) = _opcodes(r.implementation.code);
        assertEq(selfdestructs + callcodes + delegatecalls, 0, "no SELFDESTRUCT, no CALLCODE, no DELEGATECALL");

        DeployHarness plain = new DeployHarness();
        (OpenFactory p,) = plain.deploy(ZUID, false, ska);
        assertEq(p.classReleaseOf(id).implementation, address(0), "the default registers no PqVault");
        assertFalse(p.classKindEnabled(4, 0));
    }

    /// The opcodes of `c` up to its last INVALID (solc's trailing data after it), PUSH data skipped.
    function _opcodes(bytes memory c) internal pure returns (uint256 sd, uint256 cc, uint256 dc) {
        uint256 end = c.length;
        while (end > 0 && c[end - 1] != 0xfe) --end;
        for (uint256 i; i < end; ++i) {
            uint8 op = uint8(c[i]);
            if (op == 0xff) ++sd;
            if (op == 0xf2) ++cc;
            if (op == 0xf4) ++dc;
            if (op >= 0x60 && op <= 0x7f) i += op - 0x5f;
        }
    }

    /// Plan T30 (regulated-kinds spec §6.1): `DEPLOY_ZETHER` also deploys the regulated Zether releases 10 and 11 (version 1,
    /// env 1: the base kind's deps with the taxed verifier for the pool's, its closure, `RegulatedLib` and `ZetherTaxLib`
    /// pinned, the UA registry and the router; `implArgs` the
    /// registry code pin), gated by `chainUid()`, both kinds enabled; JSON `implementation_{normal,wrapped}_zether_regulated_bls12381`.
    function test_deployZetherRegulatedPath() public {
        DeployHarness h = new DeployHarness();
        (OpenFactory f, string memory json) = h.deploy(ZUID, true, ska);
        IOpenFactory.TokenKind[2] memory ks =
            [IOpenFactory.TokenKind.NORMAL_ZETHER_REGULATED, IOpenFactory.TokenKind.WRAPPED_ZETHER_REGULATED];
        string[2] memory keys =
            [".implementation_normal_zether_regulated_bls12381", ".implementation_wrapped_zether_regulated_bls12381"];
        for (uint256 i; i < 2; ++i) {
            IOpenFactory.TokenKind k = ks[i];
            address w = f.implementationOf(k, 1);
            assertTrue(w.code.length != 0, "the release");
            assertEq(NormalZetherRegulatedToken(w).kind(), 10 + i, "the release's kind");
            assertEq(vm.parseJsonAddress(json, keys[i]), w);
            assertEq(NormalZetherRegulatedToken(w).chainUid(), bytes32(0), "a release carries no env");
            assertTrue(f.tokenKindEnabled(k), "enabled");
            assertEq(
                NormalZetherRegulatedToken(w).COMPLIANCE_REGISTRY_CODEHASH(),
                keccak256(type(ComplianceRegistry).runtimeCode),
                "the registry code pin in implArgs"
            );
            IFactoryToken.Env memory e = envClosure(f.tokenEnvOf(k, 1), w); // T66b: each env's body modules after its closure
            IFactoryToken.Env memory b = envClosure(
                f.tokenEnvOf(IOpenFactory.TokenKind(2 + i), 1), f.implementationOf(IOpenFactory.TokenKind(2 + i), 1)
            );
            // the base kind's env libraries (DeployBase's order), `RegulatedLib`, `ConfTaxLib` and `ZetherTaxLib`: the closure as a set
            address[] memory want = closureLibs(k);
            assertEq(e.libs.length, want.length, "link closure");
            for (uint256 j; j < b.libs.length; ++j) {
                assertEq(e.libs[j], b.libs[j], "the base kind's closure");
            }
            assertEq(e.libs[b.libs.length], address(RegulatedLib), "RegulatedLib");
            assertEq(e.libs[b.libs.length + 2], address(ZetherTaxLib), "ZetherTaxLib");
            for (uint256 j; j < want.length; ++j) {
                bool found;
                for (uint256 m; m < e.libs.length; ++m) {
                    found = found || e.libs[m] == want[j];
                }
                assertTrue(found, "every library of the closure");
            }
            for (uint256 j; j < e.libs.length; ++j) {
                assertEq(e.libCodeHashes[j], e.libs[j].codehash, "pinned");
            }
            assertEq(e.deps.length, 7, "a taxed release with the pool");
            for (uint256 j; j < 5; ++j) {
                assertEq(e.deps[j], b.deps[j], "the base kind's verifiers, disclosure and pool verifier set");
            }
            assertTrue(IZetherTaxVerifier(e.deps[5]).taxRoleBalance(), "the balance's taxed verifier");
            assertTrue(IZetherPoolTaxVerifier(e.deps[6]).taxRolePool(), "the pool's taxed verifier");
            assertEq(e.registry, vm.parseJsonAddress(json, ".ua_registry"));
            assertEq(f.govRouter(), vm.parseJsonAddress(json, ".governance_router"));
            _taxedRow(h.releases(), i == 0 ? ".NormalZetherRegulatedToken" : ".WrappedZetherRegulatedToken", w, e);
        }
        assertFalse(vm.keyExistsJson(h.releases(), ".NormalZetherToken.taxedEntry"), "kind 2 has no taxed entry");
        DeployHarness plain = new DeployHarness();
        (OpenFactory g,) = plain.deploy(ZUID, false, ska);
        assertEq(g.implementationOf(ks[0], 1), address(0), "no Zether stack, no regulated Zether release");
        assertFalse(g.tokenKindEnabled(ks[1]));
    }

    /// The catalogue words of a taxed release (`DeployBase._taxFields`) in its row `p` of the list `r`, against the release
    /// `w` itself: each name written is an entry of its ABI (`script/modules/entries.json`) whose selectors `w` dispatches,
    /// and the balance's id is what an instance of it under `e`, the release's env, answers. The Zether pool's id is its
    /// verifier's in `e` (no token view has it). The PQZ split and pool ids are the set's: a token answers them only
    /// configured so (`PqzTax*.t.sol`, `PoolTax*.t.sol`).
    function _taxedRow(string memory r, string memory p, address w, IFactoryToken.Env memory e) internal {
        assertEq(vm.parseJsonAddress(r, string.concat(p, ".address")), w, "the row");
        this.entryOf(r, p, ".taxedEntry", "mtxConfidentialPayWithTax", w);
        this.entryOf(r, p, ".minAmtSetter", "setConfMinAmt", w);
        bytes32 id = vm.parseJsonBytes32(r, string.concat(p, ".proofSystemIdTax"));
        IFactoryToken.ChainEnv memory c;
        (c.chainUid, c.registry, c.deps, c.params) = (ZUID, e.registry, e.deps, e.params);
        assertEq(IZetherTaxVerifier(EnvKit.clone(w, c)).proofSystemIdTax(), id, "an instance's proofSystemIdTax()");
        if (NormalZetherRegulatedToken(w).kind() < 12) {
            assertEq(id, keccak256("scaas/zether/sigma-bullets/bls12-381/n64-n64/v3/tax"), "ZTX-0010");
            this.entryOf(r, p, ".taxedPoolEntry", "mtxPoolPayWithTax", w);
            bytes32 pool = IZetherTaxVerifier(e.deps[6]).proofSystemIdTax();
            assertEq(vm.parseJsonBytes32(r, string.concat(p, ".poolProofSystemIdTax")), pool, "the pool's tax id");
            return;
        }
        assertEq(vm.parseJsonString(r, string.concat(p, ".pqzSet")), PqzSet.NAME);
        assertEq(vm.parseJsonBytes32(r, string.concat(p, ".proofSystemIdTaxSplit")), PqzSet.PQZL_TAX_SPLIT_ID);
        assertEq(vm.keyExistsJson(r, string.concat(p, ".taxedPoolEntry")), PqzSet.HAS_POOL, "the pool's entry");
        if (!PqzSet.HAS_POOL) return;
        this.entryOf(r, p, ".taxedPoolEntry", "mtxPoolPayWithTax", w);
        assertEq(vm.parseJsonBytes32(r, string.concat(p, ".poolProofSystemIdTaxMds")), PqzSet.PQZH_POOL_TAX_ID_MDS);
        assertEq(vm.parseJsonBytes32(r, string.concat(p, ".poolProofSystemIdTaxP2")), PqzSet.PQZH_POOL_TAX_ID_P2);
    }

    /// Word `f` of row `p` is `name`, and `name` is an entry of the release `w`: in its ABI, every selector of it in the
    /// dispatcher of `w` (a `PUSH4`). External: its memory (the whole list) is its own frame's.
    function entryOf(string calldata r, string calldata p, string calldata f, string calldata name, address w)
        external
        view
    {
        assertEq(vm.parseJsonString(r, string.concat(p, f)), name);
        string memory kinds = vm.readFile("./script/modules/entries.json"); // {"kinds": {<release>: [{sel, sig, …}]}}
        string memory mark = string.concat('\n  "', vm.split(p, ".")[1], '": [\n');
        string memory rows = vm.split(vm.split(kinds, mark)[1], "\n  ]")[0];
        // each part but the last ends with the selector of an entry `name(…)`
        string[] memory parts = vm.split(rows, string.concat('",\n    "sig": "', name, "("));
        assertGt(parts.length, 1, string.concat(name, " is no entry of the release's ABI"));
        string memory code = vm.toString(w.code);
        for (uint256 i; i + 1 < parts.length; ++i) {
            string[] memory q = vm.split(parts[i], '"');
            assertTrue(vm.contains(code, string.concat("63", q[q.length - 1])), string.concat(name, ": not dispatched"));
        }
    }

    /// Plan T33 (regulated-kinds spec §6.1): each regulated release published as its stack deploys it: 8, 9 by
    /// `DEPLOY_REGULATED`, 10, 11 by `DEPLOY_ZETHER` (`DeployBase`), 12, 13 as `script/pqz/e2e.py` does (its base PQZ kind's
    /// env with `RegulatedLib`, `implArgs` the registry pin; a forge EVM has no PQZ precompile, so a contract stands in for
    /// the verifier as in `_release`). Each: version 1 on env 1, its kind, gated, enabled, `RegulatedLib` in `Env.libs`
    /// with its code hash in `libCodeHashes`, the UA registry and the router of this deploy (T32's move), and a
    /// `COMPLIANCE_REGISTRY_CODEHASH` equal to the code of the registry this deploy put up (`compliance_registry`).
    function test_regulatedReleasesPublished_8() public {
        _published(IOpenFactory.TokenKind.NORMAL_REGULATED);
    }

    function test_regulatedReleasesPublished_9() public {
        _published(IOpenFactory.TokenKind.WRAPPED_REGULATED);
    }

    function test_regulatedReleasesPublished_10() public {
        _published(IOpenFactory.TokenKind.NORMAL_ZETHER_REGULATED);
    }

    function test_regulatedReleasesPublished_11() public {
        _published(IOpenFactory.TokenKind.WRAPPED_ZETHER_REGULATED);
    }

    function test_regulatedReleasesPublished_12() public {
        _published(IOpenFactory.TokenKind.NORMAL_PQZ_REGULATED);
    }

    function test_regulatedReleasesPublished_13() public {
        _published(IOpenFactory.TokenKind.WRAPPED_PQZ_REGULATED);
    }

    /// Owner 2026-11-15 (`DEPLOY_PQZ`): with every flag and the `PqzKeyVerifier` `deploy.sh evm`'s first step builds on the chain
    /// (here a stand-in with the getters `DeployBase` checks; forge has no PQZ precompile), the deploy publishes the 12 token
    /// kinds 0-5 and 8-13, version 1, enabled; the gen-1 registry lists `pqz-mlwe` 0x0142 on it and `mldsa87` 0x0134 (on the
    /// cache: no chain profile here, FP-9) and the gate (the chain's `PQZ` self-test forced to pass) holds; the PQZ envs: deps
    /// `[PQZ_KEY_VERIFIER, the sink pointer]` (one dependency at the set without a pool), the kind's link closure, the
    /// regulated ones the registry pin. pqz-pool L2 Task 27 (PWR-0016, B-4): at a set with a pool this is row 2 on the priced
    /// schedule (op 6 this set's, op 15 the complete schedule) with the pointer stored; the fresh line holds no proven key,
    /// so kind 5 is left (the named line, no revert) and the continuation publishes it on the same factory and registry
    /// after one proven registration on the line.
    function test_deployPqzPublishesEveryKind() public {
        DeployHarness h = new DeployHarness();
        h.setWrapped(true);
        h.setRegulated(true);
        h.setComplianceAdmin(address(this));
        address pqv = address(new PqzKeyVerifierStandIn());
        h.setPqz(true, pqv);
        h.forcePq(true);
        // PWR-0016 (pqz-pool L2 Task 24b): the kind 4 / 5 releases publish only where the precompile answers op 6 and the
        // complete schedule's op 15; the stand-in verifier's chain answers both for the deploy
        vm.mockCall(PqzSafety.PQZ, hex"0600000000", abi.encode(PqzSafety.SELFTEST));
        Catalogue.PoolSchedule memory was = Catalogue.poolScheduleOn();
        (OpenFactory f, string memory json) = h.deploy(ZUID, true, ska);
        IUARegistry reg = IUARegistry(vm.parseJsonAddress(json, ".ua_registry"));
        if (PqzSet.HAS_POOL) {
            assertEq(f.latestVersion(IOpenFactory.TokenKind.WRAPPED_PQZ), 0, "kind 5 left: no proven key on the line");
            assertFalse(f.tokenKindEnabled(IOpenFactory.TokenKind.WRAPPED_PQZ), "kind 5 not enabled");
            // one proven registration on the line (the stand-in verifier proves nothing: the list's answer stands in)
            vm.mockCall(address(reg), abi.encodeCall(IUARegistry.uaCount, (UAKinds.PQZ_MLWE)), abi.encode(uint256(1)));
            h.continuePqz(f, ZUID);
            assertEq(f.tokenEnvOf(IOpenFactory.TokenKind.WRAPPED_PQZ, 1).registry, address(reg), "the same registry");
        }
        Catalogue.poolScheduleOff(was);
        uint8[12] memory ks = [0, 1, 2, 3, 4, 5, 8, 9, 10, 11, 12, 13];
        for (uint256 i; i < 12; ++i) {
            IOpenFactory.TokenKind k = IOpenFactory.TokenKind(ks[i]);
            assertTrue(f.implementationOf(k, 1) != address(0), string.concat("release of kind ", vm.toString(ks[i])));
            assertTrue(f.tokenKindEnabled(k), string.concat("kind enabled ", vm.toString(ks[i])));
        }
        assertTrue(reg.kindEnabled(0x0142) && reg.kindEnabled(0x0134), "the gen-1 registry lists 0x0142 and 0x0134");
        assertEq(vm.parseJsonAddress(json, ".pqz_key_verifier"), pqv);
        assertEq(vm.parseJsonString(json, ".mldsa87_path"), "cache");
        assertEq(
            vm.parseJsonAddress(json, ".implementation_wrapped_pqz_regulated"),
            f.implementationOf(IOpenFactory.TokenKind(13), 1)
        );
        for (uint8 k = 4; k <= 13; k += (k == 5 ? 7 : 1)) {
            IOpenFactory.TokenKind kk = IOpenFactory.TokenKind(k);
            address w = f.implementationOf(kk, 1);
            IFactoryToken.Env memory env = envClosure(f.tokenEnvOf(kk, 1), w);
            assertEq(
                env.deps.length, PqzSet.HAS_POOL ? 2 : 1, "the pool's sink pointer at a set with a pool (PQP-0005)"
            );
            assertEq(env.deps[0], pqv, "the PqzKeyVerifier");
            if (PqzSet.HAS_POOL) {
                assertTrue(PublishGuard.sinkOk(env.deps[1], ZUID), "the sink key of this chain and set (Task 27)");
            }
            address[] memory want = closureLibs(kk);
            assertEq(env.libs.length, want.length, "link closure");
            for (uint256 j; j < env.libs.length; ++j) {
                bool found;
                for (uint256 m; m < want.length; ++m) {
                    found = found || want[m] == env.libs[j];
                }
                assertTrue(found, "a library of the closure");
            }
            if (k >= 12) {
                assertEq(
                    NormalRegulatedToken(w).COMPLIANCE_REGISTRY_CODEHASH(),
                    vm.parseJsonAddress(json, ".compliance_registry").codehash,
                    "the registry pin"
                );
                _taxedRow(h.releases(), k == 12 ? ".NormalPqzRegulatedToken" : ".WrappedPqzRegulatedToken", w, env);
            }
        }
    }

    /// `DEPLOY_PQZ` without `PQZ_KEY_VERIFIER` (a chain without the PQZ precompile: the first step built none): at a set with a
    /// pool PWR-0016's row 1 (pqz-pool L2 Task 27, ARCH-POS-0018): kinds 4, 5, 12, 13 published under `[0, the sink pointer]`
    /// with no call at the precompile's address and no key asked; at the set without a pool refused by name, as at `dev`.
    /// A chain whose probe passes and whose registry would miss the kind is refused. (The `mldsa87` 0x0134 cases are in
    /// `legacy/fndsa-precompile/`: FP-9, the chain profile decides each PQ verify kind.)
    function test_deployPqzRefusals() public {
        DeployHarness h = new DeployHarness();
        h.setPqz(true, address(0));
        if (PqzSet.HAS_POOL) {
            vm.mockCallRevert(PqzSafety.PQZ, bytes(""), bytes("every call fails"));
            vm.expectCall(PqzSafety.PQZ, bytes(""), 0);
            (OpenFactory f,) = h.deploy(ZUID, false, ska);
            for (uint8 k = 4; k <= 13; k += (k == 5 ? 7 : 1)) {
                IFactoryToken.Env memory env = f.tokenEnvOf(IOpenFactory.TokenKind(k), 1);
                assertEq(f.latestVersion(IOpenFactory.TokenKind(k)), 1, "row 1: published");
                assertEq(env.deps[0], address(0), "no verifier");
                assertTrue(PublishGuard.sinkOk(env.deps[1], ZUID), "the sink pointer");
            }
            vm.clearMockedCalls();
        } else {
            vm.expectRevert(
                bytes(
                    "DEPLOY_PQZ: no PQZ_KEY_VERIFIER (deploy.sh evm's pq-verifiers step needs the chain's PQZ precompile)"
                )
            );
            h.deploy(ZUID, false, ska);
        }
        h = new DeployHarness();
        h.forcePq(true);
        vm.expectRevert(
            bytes(
                "gen-1 registry: PQ precompile kind 0x0142 the probe passes is missing (PQZ_KEY_VERIFIER: deploy.sh evm's pq-verifiers step)"
            )
        );
        h.deploy(ZUID, false, ska);
    }

    function _published(IOpenFactory.TokenKind k) internal {
        DeployHarness h = new DeployHarness();
        h.setRegulated(true);
        h.setComplianceAdmin(address(this));
        uint8 b = uint8(k) - 8;
        (OpenFactory f, string memory json) = h.deploy(ZUID, b == 2 || b == 3, ska);
        address router = vm.parseJsonAddress(json, ".governance_router");
        address w;
        if (b < 4) {
            string[4] memory keys = [
                ".implementation_normal_regulated",
                ".implementation_wrapped_regulated",
                ".implementation_normal_zether_regulated_bls12381",
                ".implementation_wrapped_zether_regulated_bls12381"
            ];
            w = f.implementationOf(k, 1);
            assertEq(vm.parseJsonAddress(json, keys[b]), w, "the JSON key");
        } else {
            // e2e.py's steps: publishTokenEnv(k, 1, base env + RegulatedLib), deployTokenImplementation(k, 1, 1, code, pin), enable
            IFactoryToken.Env memory e =
                pinned(plainEnv(address(f), address(0), ZUID, vm.parseJsonAddress(json, ".ua_registry"), false), k);
            e.deps = new address[](1);
            e.deps[0] = router; // the PQZ constructor checks code only
            bytes memory code =
                b == 4 ? type(NormalPqzRegulatedToken).creationCode : type(WrappedPqzRegulatedToken).creationCode;
            (address[] memory ms, bytes memory args) = deployKindModules(uint8(k), address(f), regArgs()); // T66b
            vm.startPrank(address(h));
            f.publishTokenEnv(k, 1, EnvKit.uidOf(address(f)), withModules(e, ms));
            w = f.deployTokenImplementation(k, 1, 1, code, args, EnvKit.uidOf(address(f)));
            f.setTokenKindEnabled(k, true, EnvKit.uidOf(address(f)));
            vm.stopPrank();
        }
        assertEq(NormalRegulatedToken(w).kind(), uint8(k), "the release's kind");
        assertEq(NormalRegulatedToken(w).chainUid(), bytes32(0), "a release carries no env");
        assertTrue(f.tokenKindEnabled(k), "enabled");
        address creg = vm.parseJsonAddress(json, ".compliance_registry");
        assertEq(
            NormalRegulatedToken(w).COMPLIANCE_REGISTRY_CODEHASH(),
            creg.codehash,
            "the pin = the deployed registry's code"
        );
        IFactoryToken.Env memory env = envClosure(f.tokenEnvOf(k, 1), w); // T66b: the body modules after the closure
        address[] memory want = closureLibs(k);
        assertEq(env.libs.length, want.length, "link closure");
        bool lib;
        for (uint256 j; j < env.libs.length; ++j) {
            assertEq(env.libCodeHashes[j], env.libs[j].codehash, "pinned");
            lib =
                lib || (env.libs[j] == address(RegulatedLib) && env.libCodeHashes[j] == address(RegulatedLib).codehash);
            bool found;
            for (uint256 m; m < want.length; ++m) {
                found = found || want[m] == env.libs[j];
            }
            assertTrue(found, "a library of the closure");
        }
        assertTrue(lib, "RegulatedLib in libs and libCodeHashes");
        assertEq(env.registry, vm.parseJsonAddress(json, ".ua_registry"));
        assertEq(f.govRouter(), router, "the factory's router = this deploy's");
        assertEq(GovernanceBase(w).GOV_ROUTER(), address(0), "a release carries no env");
    }

    /// Plan T33 (regulated-kinds spec §6.1, F-21; CTR-AS-0007, CTR-AS-0016): `DEPLOY_REGULATED` puts up one canonical
    /// `ComplianceRegistry` by CREATE2, its admin the native id of `COMPLIANCE_ADMIN` (any account, round 3r; none refused by
    /// the registry's constructor, `AdminZero`) and its router this deploy's (spec §5.3), its code the regulated releases' pin
    /// whatever the admin and router; JSON `compliance_registry`, `compliance_registry_codehash`. The
    /// admin's `ELIGIBLE_CONTRACT` rows for a DEX venue (`createDex`) and its `DexPuller` let a `KYC` token (round 3s) reach the
    /// venue, which it refuses before them.
    /// G-10 (the re-review of 2026-11-25): the book's `open_factory_lib` is the library the factory links: code there, and
    /// its 20 bytes in the factory's runtime (a linked library's address is a PUSH20 of the caller's code); the control: an
    /// address the factory does not link is not found there.
    function test_openFactoryLibBooked() public {
        DeployHarness h = new DeployHarness();
        (OpenFactory f, string memory json) = h.deploy(ZUID, false, ska);
        address lib = vm.parseJsonAddress(json, ".open_factory_lib");
        assertTrue(lib.code.length != 0, "the library's code");
        assertTrue(_holds(address(f).code, abi.encodePacked(lib)), "its address in the factory's runtime");
        assertFalse(_holds(address(f).code, abi.encodePacked(address(h))), "the control: another address is not");
    }

    function _holds(bytes memory code, bytes memory x) internal pure returns (bool) {
        for (uint256 i; i + x.length <= code.length; ++i) {
            uint256 j;
            while (j < x.length && code[i + j] == x[j]) ++j;
            if (j == x.length) return true;
        }
        return false;
    }

    function test_registryDeployedAndDexAttested() public {
        DeployHarness h = new DeployHarness();
        h.setRegulated(true);
        h.setComplianceAdmin(address(this));
        (OpenFactory f, string memory json) = h.deploy(ZUID, false, ska);
        ComplianceRegistry r = ComplianceRegistry(vm.parseJsonAddress(json, ".compliance_registry"));
        bytes32 pin = keccak256(type(ComplianceRegistry).runtimeCode);
        assertEq(address(r).codehash, pin, "the canonical code");
        assertEq(vm.parseJsonBytes32(json, ".compliance_registry_codehash"), pin, "JSON codehash");
        address router = vm.parseJsonAddress(json, ".governance_router");
        assertEq(r.admin(), nid(address(this)), "COMPLIANCE_ADMIN");
        assertEq(r.govRouter(), router, "the chain's router");
        assertEq(r.chainUid(), ZUID, "the chain's word (CTR-GOV-27)");
        assertEq(
            address(r),
            vm.computeCreate2Address(
                keccak256("scaas.deploy.v1"),
                keccak256(
                    abi.encodePacked(
                        type(ComplianceRegistry).creationCode, abi.encode(nid(address(this)), router, ZUID)
                    )
                ),
                address(h)
            ),
            "CREATE2"
        );

        address dex = f.createDex(
            1,
            abi.encode(ISCaaSDex.DexConfig(nid(address(this)), 0, address(0x7EA5), false, 0, address(0), 0, 0)),
            "venue"
        );
        address puller = SCaaSDex(dex).puller();
        address alice = address(0xA11CE);
        _attest(r, nid(alice), 1, type(uint64).max);
        IFactoryToken.TokenConfig memory c;
        (c.name, c.symbol, c.admin) = ("Reg", "REG", nid(address(0x0A11)));
        c.features = (1 << GovernanceBits.PAYABLE) | (1 << GovernanceBits.KYC); // round 3s: the registry check is bit 28
        (c.initialSupply, c.initialHolder) = (1000, alice);
        (c.reg.complianceRegistry, c.reg.requiredFlags, c.reg.termsHash) = (address(r), 1, keccak256("terms"));
        address t = f.createToken(IOpenFactory.TokenKind.NORMAL_REGULATED, 1, abi.encode(c), "t");
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IRegulatedToken.NotEligible.selector, nid(dex), 0));
        IERC20(t).transfer(dex, 1);

        bytes32[] memory a = new bytes32[](2);
        uint64[] memory fl = new uint64[](2);
        uint64[] memory vu = new uint64[](2);
        (a[0], a[1], fl[0], fl[1], vu[0], vu[1]) = (nid(dex), nid(puller), 8, 8, type(uint64).max, type(uint64).max);
        r.setCompliance(a, fl, vu, ZUID); // the admin's call (this test is COMPLIANCE_ADMIN); the registry's word
        for (uint256 i; i < 2; ++i) {
            (uint64 flags, uint64 until, uint32 id) = r.complianceOf(a[i]);
            assertEq(flags, 8, "ELIGIBLE_CONTRACT");
            assertEq(until, type(uint64).max);
            assertEq(id, 0, "an admin row");
            assertTrue(r.hasFlags(a[i], 1, 0), "eligible for any requiredFlags");
        }
        vm.prank(alice);
        IERC20(t).transfer(dex, 1);
        assertEq(IERC20(t).balanceOf(dex), 1, "the venue receives");

        DeployHarness none = new DeployHarness();
        none.setRegulated(true);
        vm.expectRevert(abi.encodeWithSelector(IComplianceRegistry.AdminZero.selector));
        none.deploy(ZUID, false, ska);
        none.setComplianceAdmin(address(0xE0A)); // an EOA: any account is an admin since round 3r
        (, json) = none.deploy(ZUID, false, ska);
        assertEq(ComplianceRegistry(vm.parseJsonAddress(json, ".compliance_registry")).admin(), nid(address(0xE0A)));
    }

    function _attest(ComplianceRegistry r, bytes32 account, uint64 flags, uint64 until) internal {
        bytes32[] memory a = new bytes32[](1);
        uint64[] memory fl = new uint64[](1);
        uint64[] memory vu = new uint64[](1);
        (a[0], fl[0], vu[0]) = (account, flags, until);
        r.setCompliance(a, fl, vu, EnvKit.regUidOf(address(r)));
    }

    /// The `WRAPPED` release is gated as every release (NET-EVM-0006, GD-4): one gas below its own need, by name, and nothing of
    /// the release sent; the releases before it (NORMAL, the DEX) pass that limit.
    function test_wrappedReleaseIsGated() public {
        DeployHarness h = new DeployHarness();
        h.setWrapped(true);
        uint256 need = h.gasNeed("WrappedToken");
        // T66b: the release (17,808 B) now needs less than the UA registry before it, so a deploy at `need - 1` stops at the
        // registry's gate first; the WRAPPED release's own gate is checked by name
        vm.expectRevert(
            bytes(
                string.concat(
                    "block gas limit ",
                    vm.toString(need - 1),
                    " < ",
                    vm.toString(need),
                    " needed to deploy the WrappedToken release (NET-EVM-06)"
                )
            )
        );
        h.checkGas("WrappedToken", need - 1);
        h.checkGas("WrappedToken", need);
        h.limitBlockGas(need - 1);
        vm.expectRevert(); // nothing of the release is sent: the deploy refuses before it
        h.deploy(ZUID, false, ska);
        h.limitBlockGas(0);
        // ua-mtx-merge T1: `size-baseline/`'s WrappedToken row 52,297 -> 51,436 B, so the control moves with it;
        // T2: 51,436 -> 46,804 B; T3: 46,804 -> 45,140 B; T6: 45,140 -> 42,669 B; T24: 42,669 -> 42,985 B;
        // T25: 42,985 -> 43,333 B; T26: 43,333 -> 43,552 B; pay-meta-tax T37: 43,552 -> 43,667 B; T38: 43,667 -> 43,714 B;
        // T39: 43,714 -> 43,711 B; T40: 43,711 -> 43,503 B (lever 5: `_payMeta` in `MtxPipelineLib`); chain-neutral T72:
        // 43,503 -> 44,456 B (the env read from the clone's code, `chainEnv`, `validateEnv`); 3f T44: 44,456 -> 44,610 B (the
        // three PQZ verifier fields refused by `_requireUnused`); 3h T60: 44,610 -> 44,635 B (`proofStore` refused there too);
        // T83: 44,635 -> 45,522 B (the pay records' views and `_payRecord`, the v3 `PayMeta` tuple); T66b (the body
        // modules): 45,522 -> 17,808 B, under the registry's 28,165, so the code limit is checked on the release by name;
        // group 3l: 17,808 -> 19,366 B (the five wrap-limit stubs); merge3k (+ ua-mtx-liquidity's `mtxLiquidityPull` stub):
        // 19,366 -> 19,532 B; Fable review fixes 2026-11-11 (B P3-1, B P2-1 in the ERC-20 core): 19,532 -> 19,626 B;
        // fix2 CTR-GOV-0027's Change (`transferAdmin(bytes32,bytes32)`'s stub in the dispatcher): 19,626 -> 19,652 B; fix3
        // CTR-GOV-0028 (the five admin stubs take `chainUid_`): 19,652 -> 19,743 B; round 3zb + 3zc (the six supply-cap stubs,
        // the holder entries' chain word, CTR-GOV-0028 Change / -30): 19,743 -> 19,988 B; code-format F2 (`bytecode_hash =
        // "none"`, the metadata hash leaves the code): 19,988 -> 19,947 B; bls-multi Task 5 (kind 0x0121 joins SIGNING and
        // MEMBER, +16 B on every token: the inlined kind-set test): 19,947 -> 19,963 B; contract-missing-items (the row
        // moved down to the measured size, no contract changed): 19,963 -> 19,140 B
        h.limitCode(19_139);
        vm.expectRevert(bytes("WrappedToken runtime 19140 B > chain code limit 19139 B (CHAIN_CODE_LIMIT, CTR-GOV-19)"));
        h.requireGas("WrappedToken");
    }

    /// Spec S8, §3.1: one `GovernanceRouter` per chain, CREATE2 before every release, gated by `chainUid()`, named by every
    /// release env and every release's `GOV_ROUTER`.
    function test_routerDeployedAndGated() public {
        DeployHarness h = new DeployHarness();
        h.setWrapped(true);
        (OpenFactory f, string memory json) = h.deploy(ZUID, true, ska);
        address r = vm.parseJsonAddress(json, ".governance_router");
        assertTrue(r.code.length != 0);
        assertEq(GovernanceRouter(r).chainUid(), ZUID, "gated");
        assertEq(address(GovernanceRouter(r).registry()), vm.parseJsonAddress(json, ".ua_registry"));
        for (uint8 k; k <= 3; ++k) {
            IOpenFactory.TokenKind kind = IOpenFactory.TokenKind(k);
            assertEq(GovernanceBase(f.implementationOf(kind, 1)).GOV_ROUTER(), address(0), "a release carries no env");
        }
        assertEq(f.govRouter(), r, "the factory's router: every clone's env");
        assertEq(
            GovernanceBase(vm.parseJsonAddress(json, ".dex_implementation")).GOV_ROUTER(), address(0), "DEX release"
        );
    }

    /// NET-EVM-0006, C5-1: the deploy gate's need, `runtime x 1,530 + 2^24` from `size-baseline/`, fits 200 M for every
    /// release (the six kinds, the DEX); one gas below the need is refused by name (the control).
    function test_everyKindsReleaseFitsTwoHundredMillion() public {
        DeployHarness h = new DeployHarness();
        string[13] memory kinds = [
            "NormalToken",
            "WrappedToken",
            "NormalZetherToken",
            "WrappedZetherToken",
            "NormalPqzToken",
            "WrappedPqzToken",
            "SCaaSDex",
            "NormalRegulatedToken",
            "WrappedRegulatedToken",
            "WrappedPqzRegulatedToken",
            "NormalZetherRegulatedToken",
            "WrappedZetherRegulatedToken",
            "NormalPqzRegulatedToken"
        ];
        for (uint256 i; i < kinds.length; ++i) {
            uint256 need = h.gasNeed(kinds[i]);
            assertEq(need, sizeBaseline(kinds[i]) * 1530 + TX_GAS_CAP, kinds[i]);
            h.checkGas(kinds[i], BLOCK);
            emit log_named_uint(string.concat(kinds[i], " deploy gate need"), need);
            vm.expectRevert(
                bytes(
                    string.concat(
                        "block gas limit ",
                        vm.toString(need - 1),
                        " < ",
                        vm.toString(need),
                        " needed to deploy the ",
                        kinds[i],
                        " release (NET-EVM-06)"
                    )
                )
            );
            h.checkGas(kinds[i], need - 1);
        }
    }

    /// The release figures (plan T16): each kind's creation as one transaction (`Create2Probe`, `isolate`): regular gas
    /// (x 64/63 for the probe's call), EIP-8037 state gas, the total and x 1.05 (`--gas-estimate-multiplier 105`) against a
    /// 200 M block; regular under 2^24 (EIP-7825). Printed for runs/2026-11-03-governance-deploy-gas.txt.
    function test_releaseGasPerKind() public {
        address router = address(new GovernanceRouter(ZUID, address(this), ska, false, address(0)));
        ZetherInnerProductVerifierBls12381 ip = new ZetherInnerProductVerifierBls12381();
        zdeps = [
            address(new ZetherTransferVerifierBls12381(ip)),
            address(new ZetherBurnVerifierBls12381(ip)),
            address(ip),
            address(new ZetherDisclosure())
        ];
        Create2Probe probe = new Create2Probe();
        string[15] memory names = [
            "NormalToken",
            "WrappedToken",
            "NormalZetherToken",
            "WrappedZetherToken",
            "NormalPqzToken",
            "WrappedPqzToken",
            "SCaaSDex",
            "GovernanceRouter",
            "WrappedRegulatedToken",
            "WrappedPqzRegulatedToken",
            "NormalRegulatedToken",
            "ComplianceRegistry",
            "NormalZetherRegulatedToken",
            "WrappedZetherRegulatedToken",
            "NormalPqzRegulatedToken"
        ];
        bytes[15] memory codes = [
            _release(type(NormalToken).creationCode, IOpenFactory.TokenKind.NORMAL, router),
            _release(type(WrappedToken).creationCode, IOpenFactory.TokenKind.WRAPPED, router),
            _release(type(NormalZetherToken).creationCode, IOpenFactory.TokenKind.NORMAL_ZETHER, router),
            _release(type(WrappedZetherToken).creationCode, IOpenFactory.TokenKind.WRAPPED_ZETHER, router),
            _release(type(NormalPqzToken).creationCode, IOpenFactory.TokenKind.NORMAL_PQZ, router),
            _release(type(WrappedPqzToken).creationCode, IOpenFactory.TokenKind.WRAPPED_PQZ, router),
            _dex(router),
            abi.encodePacked(
                type(GovernanceRouter).creationCode, abi.encode(ZUID, address(this), ska, false, address(0))
            ),
            _release(type(WrappedRegulatedToken).creationCode, IOpenFactory.TokenKind.WRAPPED_REGULATED, router),
            _release(type(WrappedPqzRegulatedToken).creationCode, IOpenFactory.TokenKind.WRAPPED_PQZ_REGULATED, router),
            _release(type(NormalRegulatedToken).creationCode, IOpenFactory.TokenKind.NORMAL_REGULATED, router),
            abi.encodePacked(type(ComplianceRegistry).creationCode, abi.encode(nid(address(this)), router, ZUID)), // a plain deploy
            _release(
                type(NormalZetherRegulatedToken).creationCode, IOpenFactory.TokenKind.NORMAL_ZETHER_REGULATED, router
            ), // T30
            _release(
                type(WrappedZetherRegulatedToken).creationCode, IOpenFactory.TokenKind.WRAPPED_ZETHER_REGULATED, router
            ),
            _release(type(NormalPqzRegulatedToken).creationCode, IOpenFactory.TokenKind.NORMAL_PQZ_REGULATED, router) // T31
        ];
        for (uint256 i; i < codes.length; ++i) {
            address a = probe.deploy(codes[i], bytes32(i));
            Vm.Gas memory g = vm.lastCallGas();
            assertTrue(a != address(0), names[i]);
            uint256 regular = g.gasTotalUsed * 64 / 63;
            uint256 state = uint256(int256(g.gasStateUsed));
            uint256 total = regular + state;
            emit log(string.concat(
                    "RELEASE | ",
                    names[i],
                    " | runtime ",
                    vm.toString(a.code.length),
                    " B | init ",
                    vm.toString(codes[i].length),
                    " B | regular ",
                    vm.toString(regular),
                    " | state ",
                    vm.toString(state),
                    " | total ",
                    vm.toString(total),
                    " | x1.05 ",
                    vm.toString(total * 105 / 100),
                    total * 105 / 100 <= BLOCK ? " | fits 200 M" : " | does not fit 200 M"
                ));
            assertLt(regular * 105 / 100, TX_GAS_CAP, string.concat(names[i], ": regular gas over 2^24"));
            assertLe(total * 105 / 100, BLOCK, string.concat(names[i], ": over a 200 M block"));
        }
    }

    /// Q4 (CTR-MTX-0030, R40), ua-mtx-merge T10: a chain that declares the public gate (`RELEASE_GAS_GATE=public`) gates each
    /// release on its own transaction, measured: (regular x 64/63 + EIP-8037 state) x 1.05 within the block gas limit, not
    /// `runtime x 1,530 + 2^24`. One gas below the first release's ask is refused by name before it is sent; at the largest
    /// ask the deploy goes through, below every token release's testnet formula. (Here the releases are calls inside the
    /// harness, so the figures leave out the intrinsic gas a real transaction adds; under `forge script` each is its own
    /// transaction.)
    function test_publicGateUsesMeasuredReleaseGas() public {
        // the rule itself: (regular + state) x 1.05, never max(regular, state) (a block's gas_used, EIP-8037)
        DeployHarness h = new DeployHarness();
        h.checkMeasured("X", 1_000_000, 50_000_000, 53_550_000);
        vm.expectRevert(
            bytes(
                "block gas limit 53549999 < 53550000 asked by the X release (measured regular + state x 1.05, NET-EVM-06)"
            )
        );
        h.checkMeasured("X", 1_000_000, 50_000_000, 53_549_999);

        h.setGate(2);
        h.setWrapped(true);
        h.limitBlockGas(type(uint64).max);
        (OpenFactory f,) = h.deploy(ZUID, false, ska);
        string[8] memory names = [
            "UARegistry",
            "UARegistryCoreLib",
            "UARegistryAuxLib",
            "UARegistryRegLib",
            "UARegistryPayLib",
            "NormalToken",
            "SCaaSDex",
            "WrappedToken"
        ];
        uint256 most;
        for (uint256 i; i < names.length; ++i) {
            (uint256 regular, uint256 state) = h.measured(names[i]);
            uint256 asked = (regular + state) * 105 / 100;
            emit log(string.concat(
                    "PUBLIC GATE | ",
                    names[i],
                    " | regular ",
                    vm.toString(regular),
                    " | state ",
                    vm.toString(state),
                    " | asked ",
                    vm.toString(asked),
                    " | testnet formula ",
                    vm.toString(h.gasNeed(names[i]))
                ));
            assertGt(regular, 0, names[i]);
            assertLt(asked, h.gasNeed(names[i]), string.concat(names[i], ": below the testnet formula"));
            if (asked > most) most = asked;
        }
        (, uint256 st) = h.measured("NormalToken");
        assertGe(
            st, f.implementationOf(IOpenFactory.TokenKind.NORMAL, 1).code.length * 1530, "the code deposit is in it"
        );

        (uint256 r0, uint256 s0) = h.measured("UARegistry");
        uint256 first = (r0 + s0) * 105 / 100;
        DeployHarness g = new DeployHarness();
        g.setGate(2);
        g.setWrapped(true);
        g.limitBlockGas(first - 1);
        vm.expectRevert(
            bytes(
                string.concat(
                    "block gas limit ",
                    vm.toString(first - 1),
                    " < ",
                    vm.toString(first),
                    " asked by the UARegistry release (measured regular + state x 1.05, NET-EVM-06)"
                )
            )
        );
        g.deploy(ZUID, false, ska);
        g.limitBlockGas(most);
        (OpenFactory gf,) = g.deploy(ZUID, false, ska);
        assertTrue(
            gf.implementationOf(IOpenFactory.TokenKind.WRAPPED, 1).code.length != 0, "at the largest ask: deployed"
        );
        // T66b: the token releases fell under the public asks (WrappedToken's formula 86.4 M -> 44.0 M); the UA registry keeps
        // the illustration
        assertLt(most, h.gasNeed("UARegistry"), "a limit at which the testnet gate refuses the UARegistry release");
    }

    /// Q4: the public gate also refuses a release whose regular gas x 1.05 reaches 2^24 (EIP-7825), whatever the block
    /// gas limit; one gas under passes.
    function test_publicGateRefusesRegularOver2pow24() public {
        DeployHarness h = new DeployHarness();
        vm.expectRevert(bytes("X release: regular gas x 1.05 = 16777216 >= txGasCap 16777216 (EIP-7825, NET-EVM-06)"));
        h.checkMeasured("X", 15_978_301, 0, type(uint256).max);
        h.checkMeasured("X", 15_978_300, 0, type(uint256).max);
    }

    /// Q4: the SCaaS testnet keeps the owner's formula, `runtime x 1,530 + 2^24`, and it is the default when nothing is
    /// declared; it measures nothing and refuses by the formula, by name, before anything is sent.
    function test_testnetGateFormulaUnchanged() public {
        DeployHarness h = new DeployHarness();
        assertFalse(h.publicGate(), "the default is the testnet gate");
        h.setGate(1);
        string[12] memory names = [
            "NormalToken",
            "WrappedToken",
            "NormalZetherToken",
            "WrappedZetherToken",
            "NormalPqzToken",
            "WrappedPqzToken",
            "SCaaSDex",
            "UARegistry",
            "UARegistryCoreLib",
            "UARegistryAuxLib",
            "UARegistryRegLib",
            "UARegistryPayLib"
        ];
        for (uint256 i; i < names.length; ++i) {
            assertEq(h.gasNeed(names[i]), sizeBaseline(names[i]) * 1530 + TX_GAS_CAP, names[i]);
        }
        uint256 need = h.gasNeed("UARegistry");
        h.limitBlockGas(need - 1);
        vm.expectRevert(
            bytes(
                string.concat(
                    "block gas limit ",
                    vm.toString(need - 1),
                    " < ",
                    vm.toString(need),
                    " needed to deploy the UARegistry release (NET-EVM-06)"
                )
            )
        );
        h.deploy(ZUID, false, ska);
        h.limitBlockGas(type(uint64).max);
        h.deploy(ZUID, false, ska);
        (uint256 regular, uint256 state) = h.measured("NormalToken");
        assertEq(regular + state, 0, "nothing measured");
    }

    /// Plan T10 (T2 and T7 moved the bytecode): `RelayFeeRouter` (no constructor argument: one address on every chain) and the
    /// `GovernanceRouter` (here on the SCaaS testnet's reset-1 inputs: chain_uid, registry, `SmartKeyAccount`
    /// implementation, not Hedera) at their deploy CREATE2 addresses (the deterministic deployer, the default
    /// `DEPLOY_SALT`), not the reset-1 ones (that reset's book under the SCaaS testnet's old chain id, which `node.example.toml`'s `governance_routers`
    /// names): a deploy of this tree lists the new ones.
    function test_routerAndRelayFeeRouterNewAddresses() public pure {
        bytes32 deploySalt = keccak256("scaas.deploy.v1");
        address deployer = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
        address rf = vm.computeCreate2Address(deploySalt, keccak256(type(RelayFeeRouter).creationCode), deployer);
        address router = vm.computeCreate2Address(
            deploySalt,
            keccak256(
                abi.encodePacked(
                    type(GovernanceRouter).creationCode,
                    abi.encode(
                        bytes32(0xf1f491abec46eb7c1784b7fc75a0174171b41831530e510c46b7178c02d63164),
                        address(0x838b5D28fbc07844a070818012A8a68980688C26),
                        address(0x428C6e1Cad562Dc16b2bf19515B9b08dD0361e8f),
                        false,
                        address(0)
                    )
                )
            ),
            deployer
        );
        assertTrue(rf != 0xD5D8d5e1cD81f1E83C5B6c1a4Fd9AcfF02d89BB2, "not reset 1's RelayFeeRouter");
        assertTrue(router != 0xB64D2D5f27D2d5eA951409773343D856e41Fb8E0, "not reset 1's GovernanceRouter");
        // pay-meta-tax T37: 0xaf843Ac33a5A73A2baf3E979F922Bd3c1feD6B43 -> 0x616AEe61C11e53a1a5104d448eba7574e5AE2a8b (the
        // metadata hash: `MetaTxLib` gains `PayMeta`); T38: -> 0xa615f3672E60a2e91F92463bB4Df8b4374245C8A (`relay` with
        // `batch`, `nonce`); 3g T51: 0xF1D87045dAef620300637Ed6DE7123B42f23f9aB (the metadata hash: `IUARegistry`'s versioned PQZ
        // key records); T66a item 1: -> this (the metadata hash: `IUARegistry.requirePortable`)
        // T66a item 2 (the metadata hash: IUARegistry's KEM holder docs): 0xC9C1aC557303551b16d78DBce193f02e414CAA39 -> this
        // T66a item 5 (the metadata hash: IUARegistry.popSlotsOf): 0x3d0DB1d457Ac07B199e8Bd65676AFF7fF127330E ->
        // 0x8B56809BBf5f6595351F648a499E194292B6100C; T82 (the metadata hash: the contract's new name and file, owner
        // 2026-11-09): -> 0x6e5ADaD0b26E45d76250564dC569D2C05a082762; T83 (the metadata hash: `MetaTxLib.PayMeta` v3 and
        // `PayRecord`, owner 2026-11-09): -> 0x70ba50D63EC511e4a39bf34d8EE01F3e85D3cEaC; T66b (the metadata hash: the
        // T66b sources it imports, the `IERC20MetaTx` comment of f0c03715 among them; its code unchanged):
        // 0xd981282EC3f2F979B953BDE7c7c3c4100caDfe89; Fable review fixes 2026-11-11 (the metadata hash: `MetaTxLib` loses
        // `hashStruct` / `validateMode`, B P3-3; its code unchanged): -> 0x43E08564FE056f53014bb2c40C4f845E550Eb8Cf;
        // re-check C6 (the metadata hash: `ModeUnknownBits` leaves `MetaTxLib`): 0xa3097e517E91B9e0f807815f92052212AD53a454;
        // fix2 CTR-GOV-0026 (its `rescue(asset)` to the constant dev address, under the entry guard):
        // 0x92CF546e4F32C23859255BC207B33af34F584A2A; CTR-GOV-0025 Change (the constant is the one-owner `RescueVault`):
        // 0xd96A3154BD20B4082D430E792e8245910c12F1FD; CTR-GOV-0025 Change (the two-role `RescueVault`, admin + rescuer):
        // 0xcc4746baCAFfD3605D7745AB8fE18CA44501f445; Fable fix2 V-1 (the vault's ERC-5267 fields 0x0b moved the constant):
        // 0xBbc8A5561C5d1877a3Cb0Bac6Ca80446BA100F5F; pqz-three-keys step 3 (the metadata hash: `IUARegistry` gains the
        // scoped PQZ key records, K3-0003; its code unchanged): 0x7f00524c2b24014C7db703d89c1b16B49B3aEfeF; CTR-UA-0044 (TODO 3ze; the
        // metadata hash: `IUARegistry` gains `updateMsig`, `msigStateOf`; its code unchanged): 0x3a77CAC88eeFa96E89CA64154D20dc8efcaE082C;
        // 3zh-mldsa (the metadata hash: `IUARegistry`'s `UAKeyNotCached` and `expandedKeyOf` returning `address[3]`, owner
        // 2026-11-15; its code unchanged): 0x93690B9A678b7D37221D41625563fe3f2939c1be; pqvault R1 (the metadata hash: `IUARegistry`
        // gains `requirePortableApp`, CTR-UA-0046; its code unchanged): 0x4321eD19C728Ad11767c4514a5f089E876D7De73; code-format F2
        // (`bytecode_hash = "none"`: the metadata hash leaves the creation code; its code unchanged):
        // 0x0426BdbC5334305366A944b80dC739809e24CF3E; contract toolchain round 2026-11-29 (solc 0.8.38, OpenZeppelin 5.7.0,
        // the rebuilt `RescueVault`'s `SCAAS_DEV_RESCUE`): 0xE7364F2Cd8C4feADF00711C259FC5f412cCA8b75; the vault rebuilt with
        // a new first admin (owner 2026-12-03, `SCAAS_DEV_RESCUE`): -> this
        assertEq(rf, 0xBD0DE449281423B2972d750e3D9243EB56de18fA, "RelayFeeRouter");
        // ua-mtx-merge T24: 0x2AEfB2af419765600eC00a7D0CfC4dE30f2d3750 -> 0xAb151Df7DC7CbbD9755028a27Ad0bc55a34b5b53 (the
        // router's metadata hash: `IGovernance`); T26: -> this (the two empty hooks `UAMetaTxBase` adds, its
        // `mtxCancelNonce` seats); T32: 0xBc8Df1a828dA586e5ccB8Db8942bbCC9c130cC34 -> this (the eight regulated control ops)
        // pay-meta-tax T37: 0xb7a8E5b24F6822cba41f77A6c4CdeEDAfA9399F1 -> 0xd2EaEC2593D30e536d3E0900008f66dc67A2B032 (the
        // metadata hash: `MetaTxLib.PayMeta`); T38: -> 0x2BEc911FA998177Eb0a56B94Fd4Dc5e5dae7e819 (the metadata hash:
        // `IERC20MetaTx.mtxRelayFee`); T39: -> 0xe6D87D56A2aB446F60Ec89CF75D9ab33f443C8B2 (`mtxSetTaxRate`,
        // `mtxSetTaxRecipient`); T40: -> this (the metadata hash: `IRegulatedToken`'s two tax entries; `MtxPipelineLib`'s
        // levers 5 and 6); 3g T51: 0x9F9448a2e031D1d7055c7D7b6593EA8f752c7D91 -> 0x8C7beC80b3bD61A2920083C0617555a87A5fa7E5
        // (the metadata hash: `IUARegistry`); chain-neutral T72: -> this (the metadata hash: `SaltedEIP712`'s virtual
        // domain, `UAMetaTxBase`'s immutables behind `_registry()` / `_hedera()`) 0x77826623be224e298A4Ad0edd07b520e342523A2;
        // T76: 0x773A627eD1C1CCF588DCB81799c1BFB52E5d9d57 (the router's three creation ops, S3); 3f T45: -> this (the
        // three PQZ verifier ops `mtxPqz{Set,Cancel,Revoke}Verifier`): 0x5A6E6681A1Ec31741438D863ffCC138C186FB933; T66a item 1: -> this
        // (the metadata hash: `IUARegistry.requirePortable`)
        // T66a item 2 (the metadata hash: IUARegistry's KEM holder docs): 0x0240966987610aC882D8501247EF3Ce2AC2c477B -> this
        // T66a item 5 (the metadata hash: IUARegistry.popSlotsOf): 0xbf24455f26b2cB0a343fc47a546Fd68F4b5CAEAD -> 0x3A893f1938bA3E34339D3d4b85CC13a5983A7149
        // 3h T58 (the metadata hash: IPqzToken's debit record view and `lastDebit`): -> 0x942f489e2f453AaEd2Be4B3DFb8b5dA441Fa6BdA
        // 3h T59 (the metadata hash: IPqzToken's args with `ownTag`; found by T60's suite): -> 0xA4Ab7e0673548a32B96d7164b6e81B9D6Ce29C4b
        // 3h T60 (the metadata hash: `proofStore`'s error, event and view; `ConfidentialConfig.proofStore`): ->
        // 0xB95B3fA6EDD80605484A95ffBa63B6e2e873C0C6; T61 (`mtxSetProofStore`, bit 24): -> 0x8D4632FcCd353fb46400D356B79A7171eE44d2d0;
        // T83 (the metadata hash: `IMetaTokenV2`'s pay-record views, `PaymentMeta` v3): -> 0x7d3C8bE73d8840bA378F83D8Ac1297080ceaCc03
        // T66b 3.1b (the metadata hash: `UAKinds` / `UAStore` comments naming `UARegistryCoreLib`): ->
        // 0x13CBB3D5DCb0736f87F136ad13276568A80d1aa9; T66b 4.1 (the `<X>Core` + flat-face split of `GovernanceRouterBase`,
        // 15,305 -> 15,572 B runtime): -> 0x639e34f93Ac69d6Ba31D773AC915894542180723; the factory's release entries renamed
        // (owner 2026-11-10; the metadata hash: `IOpenFactory`'s `deployTokenImplementation` / `deployImplementation`, its
        // code unchanged): -> 0x9084894b49299A2b1DFdB271e2C5Fd8D4f9bA904; group 3l (`mtxSetWrapLimits`, `mtxSetWrapMember`,
        // their typehashes; 0x7F3b13D20e51EA69BBEeF32394a76db36013FEE3 on its branch), merged (merge3k): ->
        // 0x1b8ae68e34f2710b8ba48b33fD53942F3b1a47A0; group 3p (owner 2026-11-10, CTR-UA-0041; the metadata hash: the comment of
        // `IFactoryToken` naming `PqzKeyVerifier`, was `UAPqzVerifier`): -> 0xe3E535A28d5aBCa856dE18bdc46AaD334ab71f42; the
        // directories renamed (owner 2026-11-10; the metadata hash: `UAMetaTxBase`'s comment names script/modules/gen_faces.py,
        // was script/t66b/): -> 0xb0E39bCa5EA2C70840e28Ba356606f607F54a1D3; round 3r T2 / T7a (CTR-GOV-0023: `IGovernance is IAdmin`
        // and its admin names, the three ops `mtxTransferAdmin`, `mtxAcceptAdmin`, `mtxRenounceAdmin` and their typehashes): ->
        // 0x62505351CB1f44c078fcC44C8ec9531B145C93E3; round 3r T4 (R1; the metadata hash: `IOpenFactory` without the owner in
        // `Created`, the events and `FactoryInfo`, no `contractsOfOwner`): -> 0x349b10f51bCA434cd4C3609EA8C327c755b4fA97;
        // round 3r T5 (the metadata hash: `IOpenFactory is IAdmin`, its approvals, no `registrar`): ->
        // 0x53EE55a076bDeb38b3924471aFFEEb74AD32d47E; round 3r T6 (the metadata hash: `IRegulatedToken`'s compliance
        // registry errors renamed and `ComplianceRegistryRouterMismatch`, its code unchanged): ->
        // 0xcA8b1b01BB32b807Fc7848CE3a28EfA727A28BBf; round 3r T15 (the router's view `smartKeyCloneHash()`, +52 B; the
        // metadata hash: `IOpenFactory`'s directory, spec §13): -> 0x27D74283541a0bEfd3281ADa6609dfC3221d1836; round 3r T7 (the fifteen
        // admin ops of the factory and a compliance registry, spec §5.4; owner naming 2026-11-11): ->
        // 0x668B713392eEcF586D1BAbF16be677b94a71E8f0; round 3s T4 (CTR-GOV-0024: `mtxSetAllowed`, `mtxSetDenied`,
        // `mtxEnableFeature`) and round 3t (CTR-PQZ-0036: `mtxSetVerifierFee`), both in (merge 0d6bc40c; 3t alone was
        // 0xA978FEFC6E60Bb1Bfe66F55b5A877b3C44094C3a): -> 0xf6cEa6aB1eF258779F44546EE3BD596aD2576EFe; Fable review fixes
        // 2026-11-11 (`MtxPipelineLib._callFee`'s refusals, B P3-4; the metadata hash: `MetaTxLib`, `GovernanceLib`):
        // 0xc1F97DFA09Ee3D51D370542dbD2c0f5024d8C880; re-check C1, C2, C4, C6 (the metadata hash: `GovernanceLib._cuts`,
        // `ITradeToken`, `MetaTxLib`): 0xD05a7FF11D301Cd9112Ea2eAb6174f3E84bA7c3A; fix2 D P3-2 (the deprecations and kind
        // switches carry `chainUid`, their typehashes): 0x34C0c8173824aE118c6Ec0E183290280C21530b9; fix2 D P3-5 (the metadata
        // hash: `ISCaaSDex.rescue`, `SCaaSDex`'s comments): 0xF35EF840Db3c7FD9F63e8cd86e88e2dE9CB46C29; fix2 CTR-GOV-0025 (the
        // metadata hash: `RescueLib`, `GovernanceLib.init`, `DexPuller`): 0x3B3B1Cda834b39B4541d0861226E7bE4712302AF; fix2
        // CTR-GOV-0026 (its `rescue(asset)` to the constant dev address): 0x1C8CfE54481AA3974F6967FB58d0C6ea93393b0a; fix2
        // recheck-2 P3-1 (CTR-GOV-0027: `mtxRenounceAdmin` and `UARenounceAdmin` carry `chainUid`; the metadata hash:
        // `IGovernance`, `IOpenFactory`): 0x60B276496DA55AA0dAD11DcbDaf6Eb00e1E2e51B; fix2 CTR-MTX-0086 (the payee-fee names; the
        // metadata hash: `MtxPipelineLib`, `UAMetaTxBase`, `UAKinds`): 0xAC730941186ffda9664cbAf9C386628a256F6Bd4; fix2
        // CTR-GOV-0027's Change (`mtxTransferAdmin`, the three `mtxPublish*Env`, `mtxRevokeApproval` carry `chainUid`,
        // `mtxSetChainEntries` the nested `ChainEntries`; the metadata hash: `IAdmin`, `IOpenFactory`, `IComplianceRegistry`):
        // 0x2f014B077cFcaa4a0A6C7239147DeD7FAe23877F. On ua-mtx-fix2-dex from 0x1C8CfE54…: fix2-dex CTR-DEX-0032 (the metadata
        // hash: `ISCaaSDex.DexConfig` gains `features`, `lockedFeatures`; its code unchanged):
        // 0x442Df70CD12C49b876D5552Fa40b126C5E0E662f; fix2-dex settle outcome rule (the metadata hash:
        // `ISCaaSDex.SellerOverDebited`): 0x51E43059317Bf99D7d615a0334e1781BA62CFFf5. The merge of 8f4b1b64 (both):
        // 0x34021369121a22e7A94f19778C9704a24A493a05. On ua-mtx-rescue-vault from 0x60B27649…: CTR-GOV-0025 Change (the constant
        // is the one-owner `RescueVault`): 0xcf6aB482462467de132E93aE6471e0A6d9117c9c; CTR-GOV-0025 Change (the two-role
        // `RescueVault`, admin + rescuer): 0xE8b1c2FFc9E8BC552a266E86e8Bd6046E8E6272A. The merge of e374704f (both):
        // 0xf670956b67F159a1323e12309cD375D28a44d2a3; Fable fix2 V-1 (the vault's ERC-5267 fields 0x0b moved the constant):
        // 0xc18b4D5EA8a7d88ed37Da8F26A4c4e521c38C2BA; Fable fix2 GOV-4 (the metadata hash: `IGovernance.renounceAdmin`'s
        // NatSpec): 0xB1218049Db73aF164e688b770DBC05d422624A1a; fix3 CTR-GOV-0028 (the twelve admin ops sign and forward the
        // target's `chainUid`, their typehashes; the metadata hash: `IGovernance`, `IRegulatedToken`, `IPqzToken`,
        // `IComplianceRegistry`): 0x1C62B8aa42b5c800eFa3BE1a97f62925c0d74a47; fix3 owner 2026-11-13 (`mtxRenounceRole` signs
        // and forwards the word, `UARenounceRole`'s typehash; the metadata hash: `IGovernance.renounceRole`):
        // 0xc757ebb994C1c938FF89c948B9b73B4eb0b4c2A0; pqz-three-keys step 3 (the metadata hash: `IUARegistry` gains the
        // scoped PQZ key records, K3-0003; its code unchanged): 0xCA60e74Eadd0F0A40d9A34b35D611e0Ed3fF572f; pqz-three-keys step 4
        // (the metadata hash: `IPqzToken` gains the opening fields, `mtxRollOverSigned`, `pqzSkipped`; its code unchanged):
        // 0x454bdF0b754A318ebA96d50689FB14762a255Aeb; burner-wrap-caps (round 3zb + 3zc: the chain word on 25 holder ops,
        // `mtxSetMaxSupply`, `mtxSetMaxWrapSupply`, CTR-GOV-0028 Change, CTR-GOV-0030): 0xA243e3F1a8bBc3659ac69b5AE0A571b1CF0a5E1D;
        // msig-members, CTR-UA-0044 (TODO 3ze; the metadata hash: `IUARegistry` gains `updateMsig`, `msigStateOf`; its code
        // unchanged): 0x25e38E5af7B8aeF469B92cc357f56F46898FCe70. The merge pre-reset4 (both; the metadata hash):
        // 0xEf29EBaCe18B161338a8a0f8cF34839b233127F9; 3zh-mldsa (the metadata hash: `IUARegistry`, `UAStore`, `PqUA`; owner
        // 2026-11-15; its code unchanged): 0xFf149718D2757d1afD4435AdD5c8bA80A14C2Fa4; pqvault R1 (the metadata hash: `IUARegistry`
        // gains `requirePortableApp` and `UAKinds` `appPurpose`, CTR-UA-0046; its code unchanged):
        // 0x36Ebc0Ab03EB1B67D37b6443FD04C06a4E3AB091; setAuditor A1-A8 (bit 32 AUDITOR: the router's `mtxSetAuditorKey` /
        // `mtxSetAuditorUA` ops and their typehashes) and code-format F2 (`bytecode_hash = "none"`: no metadata hash):
        // 0x7dABB8aA4F869fCC1449eF2f999af56C94058c56; bls-multi Task 5 (kind 0x0121 in `UAKinds`, compiled into `GovernanceLib`, whose address the router's code holds):
        // 0x49Df7BEb6eb1073e98A9E9A9a1acdD23C088BFe2; router-g1 G1 (CTR-GOV-0033: the `factory` constructor argument, 0 here,
        // `registryFor`, `mtxNonceFor`, the keyed nonces): 0xc9c9D1fCB3143fE165F8a6DcE2A0fB29e157ea1d; router-g1 (the keyed path
        // asks the registry itself): 0xC38E54fEf338e3428525939040Ddb14BE976F5bb; router-cancel (CTR-GOV-0033 Change: the keyed
        // cancel `mtxCancelNonceFor`, the shared `_pre`): 0xe59e41aa13dc0658B7B252106563EbeF931f0501; G-7 of the re-review of
        // 2026-11-25 (`TargetHasNoCode` at the head of `mtxCancelNonceFor`): 0x7e3FbA18C2E807206A33b61176c87a5314625F87;
        // contract toolchain round 2026-11-29 (solc 0.8.38, OpenZeppelin 5.7.0, the rebuilt `RescueVault`'s
        // `SCAAS_DEV_RESCUE`): 0x4a95459be8D974daFf7D3694cE9152043F5C1fb1; the vault rebuilt with a new first admin (owner
        // 2026-12-03, `SCAAS_DEV_RESCUE`): 0x51CfB85F8BA8Cb7e4775C44EFdfDCA7133765d07; CTR-GOV-0034 (the two pool exclusions
        // `mtxPqzPoolExclude`, `mtxZetherPoolExclude`): 0xAe27Ac2b3777553D0deA20e45817553b0319b2ec; pqz-tax C7 (PTX-0005 to
        // PTX-0008: the six ops of the confidential tax configuration): 0x40e38DB0f5dE4132EB37c6088000c486954D82b4; CTR-GOV-0038
        // (`mtxSetRoleHolderLevel`, `_preAt` in the linked `GovernanceRouterLib`): 0x4ebEBf4D677898Eb8C076403f16F8a8015659044;
        // CTR-GOV-0037 (the auditor list: `mtxEnrolAuditorUA`, `mtxEnrolAuditorKey` and the five shared ops; the leg hash in the linked
        // `WrapLimitsHashLib`): 0x44Acd56A695d71C80AFF8F7Da071EfD677E2CFe4; CTR-MTX-0023 (`MtxPipelineLib`: the token itself is no
        // fee recipient at a fee of 0 either): -> this
        assertEq(router, 0xBAb97613060e1A4478eeaFbb935Ed9eb55dF866a, "GovernanceRouter");
    }

    /// A kind's init code with the factory's append: chain-neutral releases (plan T72), `abi.encode(factory, implArgs)`;
    /// the env is the clones', not in the release's code.
    function _release(bytes memory code, IOpenFactory.TokenKind kind, address) internal returns (bytes memory) {
        // T29; T66b: the kind's body modules, deployed for this factory (their own transactions, not in these figures)
        return abi.encodePacked(
            code,
            abi.encode(address(this), kindArgs(uint8(kind), address(this), uint8(kind) >= 8 ? regArgs() : bytes("")))
        );
    }

    function _dex(address) internal returns (bytes memory) {
        return abi.encodePacked(type(SCaaSDex).creationCode, abi.encode(address(this), dexArgs(address(this))));
    }
}
