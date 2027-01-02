// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {sizeBaseline} from "../../script/SizeBaseline.sol";
import {NormalToken} from "../../src/metatx/NormalToken.sol";

import {Test, Vm} from "forge-std/Test.sol";
import {DeployHarness} from "../helpers/DeployHarness.sol";
import {OpenFactory} from "../../src/factory/OpenFactory.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {GovernanceLib} from "../../src/governance/GovernanceLib.sol";
import {GovernanceBits} from "../../src/governance/GovernanceBits.sol";
import {TokenStore} from "../../src/metatx/TokenStore.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {ZetherDisclosure} from "../../src/zether/ZetherDisclosure.sol";
import {ZetherStatements} from "../../src/zether/ZetherStatements.sol";
import {
    ZetherInnerProductVerifierBls12381,
    ZetherTransferVerifierBls12381,
    ZetherBurnVerifierBls12381
} from "../../src/zether/ZetherVerifier.sol";
import {IZetherInnerProductVerifier} from "../../src/zether/IZetherVerifier.sol";
import {ZetherTaxInnerProductVerifierBls12381} from "../../src/zether/ZetherTaxInnerProduct.sol";
import {ZetherTaxVerifierBls12381} from "../../src/zether/ZetherTaxVerifier.sol";
import {SmartKeyAccountFactory} from "../../src/account/SmartKeyAccountFactory.sol";
import {ZetherLayer} from "../../src/zether/ZetherLayer.sol";
import {NormalZetherToken} from "../../src/zether/NormalZetherToken.sol";
import {WrappedZetherToken} from "../../src/zether/WrappedZetherToken.sol";
import {ZUID} from "./helpers/ZetherFixture.sol";
import {zetherEnv, closureLibs} from "../helpers/Catalogue.sol";
import {kindArgs} from "../../script/KindModules.sol";
import {MetaTokenBase} from "../../src/metatx/MetaTokenBase.sol";
import {envClosure} from "../helpers/ProbeModules.sol";
import {IZetherPool} from "../../src/zether/pool/IZetherPool.sol";
import {IZetherPoolVerifier} from "../../src/zether/pool/IZetherPoolVerifier.sol";
import {ZetherPoolTaxVerifier} from "../../src/zether/pool/ZetherPoolTaxVerifier.sol";
import {IMetaTx} from "../../src/metatx/IMetaTx.sol";
import {PoolVerifierTwin} from "./pool/harness/PoolVerifierTwin.sol";

/// @notice `DeployBase` with `DEPLOY_ZETHER` deploys and registers the Zether stack (kinds 2 and 3, the gate on) on any
///         chain but Hedera (owner ruling 2026-10-31: no dev-chain allowlist); without it (the default) none of it.
/// F185: a CREATE2 deployer the stack test calls, so each deploy is its own transaction (`isolate`) and
/// `vm.lastCallGas()` splits its regular gas from the EIP-8037 state gas.
contract Create2Probe {
    function deploy(bytes calldata code, bytes32 salt) external returns (address a) {
        bytes memory c = code;
        assembly ("memory-safe") { a := create2(0, add(c, 32), mload(c), salt) }
    }
}

/// A test-key pool verifier set that names the release's transcript: only the deploy's key pins tell it apart.
contract PoolTwinReleaseTranscript is PoolVerifierTwin {
    constructor() PoolVerifierTwin(address(0x0b), address(0x0c), address(0x0f)) {}

    function POOL_TRANSCRIPT_SHA256() external pure override returns (bytes32) {
        return 0xfcb5f57e7053176200fda87835cd635b218f7c2753aa7f36ae1a7dfa3cb57706;
    }
}

contract ZetherDeployTest is Test {
    /// EIP-7825: the per-transaction gas cap (regular gas only under Amsterdam, EIP-8037).
    uint256 constant TX_GAS_CAP = 1 << 24;
    address ska = new SmartKeyAccountFactory(ZUID).IMPLEMENTATION();

    function _at(DeployHarness h, bytes memory initCode) internal pure returns (address) {
        return vm.computeCreate2Address(keccak256("scaas.deploy.v1"), keccak256(initCode), address(h));
    }

    /// The BLS12-381 canonical set in the factory and the JSON, and its two releases (version 1; the bn254 line is in
    /// `legacy/ua6/`, CTR-ZTH-0032); returns its transfer verifier.
    function _checkCurve(OpenFactory f, DeployHarness h, string memory json) internal view returns (address tv) {
        string memory key = "bls12381";
        uint16 c = 0; // version c + 1
        address ip = _at(h, type(ZetherInnerProductVerifierBls12381).creationCode);
        tv = _at(h, abi.encodePacked(type(ZetherTransferVerifierBls12381).creationCode, abi.encode(ip)));
        address bv = _at(h, abi.encodePacked(type(ZetherBurnVerifierBls12381).creationCode, abi.encode(ip)));
        // the env each release was deployed with (plan 5g-Z2): deps = transfer, burn, inner-product verifier, disclosure
        for (uint8 k = 2; k <= 3; ++k) {
            IOpenFactory.Release memory rel = f.releaseOf(IOpenFactory.TokenKind(k), c + 1);
            assertEq(rel.envVersion, c + 1);
            IFactoryToken.Env memory e = f.tokenEnvOf(IOpenFactory.TokenKind(k), c + 1);
            assertEq(rel.envHash, keccak256(abi.encode(e)));
            assertEq(e.deps[0], tv);
            assertEq(e.deps[1], bv);
            assertEq(e.deps[2], ip);
            assertEq(e.deps[3], _at(h, type(ZetherDisclosure).creationCode));
            e = envClosure(e, rel.implementation); // T66b: the release's body modules pinned after its closure
            assertEq(e.libs.length, closureLibs(IOpenFactory.TokenKind(k)).length); // NORMAL_ZETHER: no WrappedLib, no ZetherWrappedLib
            for (uint256 i; i < e.libs.length; ++i) {
                assertEq(e.libCodeHashes[i], e.libs[i].codehash);
            }
        }
        assertEq(vm.parseJsonAddress(json, string.concat(".zether_verifier_", key)), tv);
        assertEq(vm.parseJsonAddress(json, string.concat(".zether_burn_verifier_", key)), bv);
        assertEq(vm.parseJsonAddress(json, string.concat(".zether_inner_product_verifier_", key)), ip);
        for (uint8 k = 2; k <= 3; ++k) {
            // chain-neutral releases (plan T72): a release carries no env (its `curve()` has no verifier to ask); the
            // published env names the verifiers, every clone reads them from its code
            NormalZetherToken rel = NormalZetherToken(f.implementationOf(IOpenFactory.TokenKind(k), c + 1));
            assertEq(address(rel.verifier()), address(0));
            assertEq(address(rel.burnVerifier()), address(0));
        }
        assertEq(
            vm.parseJsonAddress(json, string.concat(".implementation_normal_zether_", key)),
            f.implementationOf(IOpenFactory.TokenKind.NORMAL_ZETHER, c + 1)
        );
        assertEq(
            vm.parseJsonAddress(json, string.concat(".implementation_wrapped_zether_", key)),
            f.implementationOf(IOpenFactory.TokenKind.WRAPPED_ZETHER, c + 1)
        );
    }

    function test_devChain_registersBothConfidentialKinds() public {
        DeployHarness h = new DeployHarness();
        (OpenFactory f, string memory json) = h.deploy(ZUID, true, ska);
        assertTrue(f.tokenKindEnabled(IOpenFactory.TokenKind.NORMAL_ZETHER));
        assertTrue(f.tokenKindEnabled(IOpenFactory.TokenKind.WRAPPED_ZETHER));
        NormalZetherToken none = NormalZetherToken(f.implementationOf(IOpenFactory.TokenKind.NORMAL_ZETHER, 1));
        WrappedZetherToken und =
            WrappedZetherToken(payable(f.implementationOf(IOpenFactory.TokenKind.WRAPPED_ZETHER, 1)));
        // CTR-ZTH-0020: one release per kind on the canonical verifiers, the curve an attribute of the release (`curve()`)
        address tv = _checkCurve(f, h, json);
        assertEq(none.kind(), TokenStore.KIND_NORMAL_ZETHER);
        assertEq(und.kind(), TokenStore.KIND_WRAPPED_ZETHER);
        address reg = vm.parseJsonAddress(json, ".ua_registry");
        assertEq(vm.parseJsonAddress(json, ".zether_registry"), reg, "the same registry");
        assertFalse(IUARegistry(reg).kindEnabled(0x0140), "zether-bn254 is in legacy/ua6/");
        assertTrue(IUARegistry(reg).kindEnabled(UAKinds.ZETHER_BLS12381));
        assertEq(IUARegistry(reg).chainUid(), ZUID);
        assertEq(IUARegistry(reg).verifyBudget(), 12_000_000);
        address dis = _at(h, type(ZetherDisclosure).creationCode);
        // chain-neutral releases (plan T72): the releases carry no env; the published envs name them, every clone reads them
        assertEq(none.registry(), address(0), "a release carries no env");
        assertEq(f.tokenEnvOf(IOpenFactory.TokenKind.NORMAL_ZETHER, 1).registry, reg);
        assertEq(f.tokenEnvOf(IOpenFactory.TokenKind.WRAPPED_ZETHER, 1).deps[3], dis);
        assertEq(f.tokenEnvOf(IOpenFactory.TokenKind.NORMAL_ZETHER, 1).smartKeyAccountImpl, ska);
        assertEq(f.tokenEnvOf(IOpenFactory.TokenKind.WRAPPED_ZETHER, 1).smartKeyAccountImpl, ska);
        assertEq(address(und.disclosure()), address(0));
        // the JSON keys the node and Odoo read
        assertEq(vm.parseJsonAddress(json, ".zether_disclosure"), dis);
        assertEq(vm.parseJsonAddress(json, ".zether_statements"), _at(h, type(ZetherStatements).creationCode));

        // a token from the deployed catalogue, on the deployed verifier
        IFactoryToken.TokenConfig memory c;
        (c.name, c.symbol, c.decimals, c.features) = ("Z", "Z", 6, 1 << GovernanceBits.PAYABLE);
        c.conf = IFactoryToken.ConfidentialConfig({
            auditorKey: "",
            shieldScale: 1,
            maxShielded: 1 << 40,
            confidentialFee: 0,
            disclosureMode: 0,
            auditorMode: 0,
            minDecoyFee: 0,
            pqzVerifyMode: 0,
            pqzVerifierUA: bytes32(0),
            pqzVerifierFixed: false,
            proofStore: 0,
            verifierFee: 0,
            verifierFeeMax: 0,
            pqzOwnKey: false,
            pqzOpening: false,
            pqzProofCarry: 0,
            pqzPool: IFactoryToken.PqzPoolConfig(0, 0, 0, 0, 0, bytes32(0), false, new uint64[](0), 0),
            zetherPool: IFactoryToken.ZetherPoolConfig(0, new uint64[](0), 0, false, 0, bytes32(0), 0)
        });
        NormalZetherToken t =
            NormalZetherToken(f.createToken(IOpenFactory.TokenKind.NORMAL_ZETHER, 1, abi.encode(c), "z"));
        assertEq(address(t.verifier()), tv);
        assertEq(t.curve(), "bls12-381");
        assertEq(t.chainUid(), ZUID);
        assertEq(t.registry(), reg, "the clone's env");
        assertEq(address(t.disclosure()), dis);
        assertEq(NormalToken(address(t)).SMART_KEY_ACCOUNT_IMPL(), ska);
        // minDecoyFee on both layers (owner 2026-10-20): a Zether token takes a non-zero one (bounds: ZetherMulti)
        c.conf.minDecoyFee = 1;
        assertEq(
            NormalZetherToken(f.createToken(IOpenFactory.TokenKind.NORMAL_ZETHER, 1, abi.encode(c), "z2"))
                .minDecoyFee(),
            1
        );
    }

    /// Q4 (CTR-MTX-0030, R40), ua-mtx-merge T10: on a chain that declares the public gate the two Zether releases are each
    /// measured as their own transaction through `deployTokenImplementation` and asked below their testnet formula.
    function test_publicGateMeasuresBothZetherReleases() public {
        DeployHarness h = new DeployHarness();
        h.setGate(2);
        h.limitBlockGas(type(uint64).max);
        (OpenFactory f,) = h.deploy(ZUID, true, ska);
        string[2] memory names = ["NormalZetherToken", "WrappedZetherToken"];
        for (uint8 k = 2; k <= 3; ++k) {
            (uint256 regular, uint256 state) = h.measured(names[k - 2]);
            assertGt(regular, 0, names[k - 2]);
            assertGe(
                state, f.implementationOf(IOpenFactory.TokenKind(k), 1).code.length * 1530, "the code deposit is in it"
            );
            assertLt((regular + state) * 105 / 100, h.gasNeed(names[k - 2]), "below the testnet formula");
        }
    }

    /// Without `DEPLOY_ZETHER` no chain gets the stack (a plain anvil deploys as before P3); with it the SCaaS testnet
    /// 22779 and the mainnet 22777 get it (owner ruling 2026-10-31, CTR-ZTH-0002 superseded, `test_testnetAndMainnet_…`)
    /// and Hedera refuses `DEPLOY_ZETHER`. One deploy per test: a `DeployHarness` (about 700 KB of runtime) costs over a
    /// billion gas to create at Amsterdam, and five in one test passed the 2^33 test gas limit.
    function _defaultNoZether(uint256 id) internal {
        vm.chainId(id);
        DeployHarness h = new DeployHarness();
        (OpenFactory f,) = h.deploy(ZUID, false, ska);
        assertFalse(f.tokenKindEnabled(IOpenFactory.TokenKind.NORMAL_ZETHER));
        assertEq(f.implementationOf(IOpenFactory.TokenKind.NORMAL_ZETHER, 1), address(0));
        assertEq(f.implementationOf(IOpenFactory.TokenKind.WRAPPED_ZETHER, 1), address(0));
        assertEq(f.implementationOf(IOpenFactory.TokenKind.NORMAL, 1) == address(0), false, "the public kinds still");
    }

    function test_defaultNoZether_anvil() public {
        _defaultNoZether(31337);
    }

    function test_defaultNoZether_31901() public {
        _defaultNoZether(31901);
    }

    function test_defaultNoZether_hedera() public {
        _defaultNoZether(298);
    }

    function test_defaultNoZether_scaasTestnet() public {
        _defaultNoZether(22779);
    }

    function test_hederaRefusesZether() public {
        vm.chainId(298);
        DeployHarness hh = new DeployHarness();
        vm.expectRevert("DEPLOY_ZETHER: not on Hedera (ZetherLayer refuses a Hedera env)");
        hh.deploy(ZUID, true, ska, true);
    }

    function test_testnetAndMainnet_registerZether() public {
        uint256[2] memory ids = [uint256(22779), 22777];
        for (uint256 i; i < ids.length; ++i) {
            vm.chainId(ids[i]);
            DeployHarness h = new DeployHarness();
            (OpenFactory f, string memory json) = h.deploy(ZUID, true, ska);
            assertTrue(f.tokenKindEnabled(IOpenFactory.TokenKind.NORMAL_ZETHER));
            assertTrue(f.tokenKindEnabled(IOpenFactory.TokenKind.WRAPPED_ZETHER));
            _checkCurve(f, h, json);
            assertTrue(IUARegistry(vm.parseJsonAddress(json, ".ua_registry")).kindEnabled(UAKinds.ZETHER_BLS12381));
            IFactoryToken.TokenConfig memory c;
            (c.name, c.symbol, c.decimals, c.features) = ("Z", "Z", 6, 1 << GovernanceBits.PAYABLE);
            c.conf = IFactoryToken.ConfidentialConfig({
                auditorKey: "",
                shieldScale: 1,
                maxShielded: 1 << 40,
                confidentialFee: 0,
                disclosureMode: 0,
                auditorMode: 0,
                minDecoyFee: 0,
                pqzVerifyMode: 0,
                pqzVerifierUA: bytes32(0),
                pqzVerifierFixed: false,
                proofStore: 0,
                verifierFee: 0,
                verifierFeeMax: 0,
                pqzOwnKey: false,
                pqzOpening: false,
                pqzProofCarry: 0,
                pqzPool: IFactoryToken.PqzPoolConfig(0, 0, 0, 0, 0, bytes32(0), false, new uint64[](0), 0),
                zetherPool: IFactoryToken.ZetherPoolConfig(0, new uint64[](0), 0, false, 0, bytes32(0), 0)
            });
            assertTrue(f.isRegisteredToken(f.createToken(IOpenFactory.TokenKind.NORMAL_ZETHER, 1, abi.encode(c), "z")));
        }
    }

    /// `NOTICE_PERIOD` (owner ruling 2026-10-20, review 5g-Z2 P2-4): safe by default — every chain outside the fixed
    /// test / dev list is a mainnet, default and floor 3 days; 22779 defaults to 10 minutes, the other test chains to 0;
    /// a value over `uint64` is refused, never truncated.
    function test_noticePeriod_mainnetFloorAndDefaults() public {
        DeployHarness h = new DeployHarness();
        uint256[8] memory test = [uint256(31337), 1337, 31950, 22779, 296, 298, 11155111, 97];
        for (uint256 i; i < test.length; ++i) {
            assertEq(h.defaultNotice(test[i]), test[i] == 22779 ? 10 minutes : 0);
            assertEq(h.noticeFor(test[i], 0), 0);
        }
        uint256[6] memory main = [uint256(22777), 295, 1, 56, 100, 987654321]; // the last: an unknown chain
        for (uint256 i; i < main.length; ++i) {
            assertEq(h.defaultNotice(main[i]), 3 days);
            assertEq(h.noticeFor(main[i], 3 days), 3 days);
            vm.expectRevert("NOTICE_PERIOD below 3 days on a mainnet (not a listed test chain)");
            h.noticeFor(main[i], 3 days - 1);
        }
        vm.expectRevert("NOTICE_PERIOD exceeds uint64");
        h.noticeFor(22779, uint256(type(uint64).max) + 1);
    }

    /// Each Zether-stack deploy fits one Osaka transaction as `deploy.sh` sends it (the verifiers through the CREATE2
    /// deployer, the releases through `OpenFactory.deployTokenImplementation`, a few k more; gas limit = forge's estimate ×
    /// `--gas-estimate-multiplier 105`) and the anvil's 64 KiB code limit. Tx gas ≈ 21,000 +
    /// calldata + the CREATE2 measured here + the 1/64 the deployer's call holds back; forge's estimate was 1.047× this
    /// figure on anvil (BLS verifier: 14,963,261 vs 14,296,783; 14,083,070 used), hence the first ×1.05.
    function test_zetherStack_fitsOneOsakaTx() public {
        address ip = address(new ZetherInnerProductVerifierBls12381());
        bytes memory ipArg = abi.encode(ip);
        // the factory's append (chain-neutral releases, plan T72): abi.encode(factory, implArgs); the env is the clones'
        // T66b: each kind's `implArgs` names its body modules (deployed here for this factory, their own transactions)
        bytes memory zArgs = abi.encode(address(this), kindArgs(2, address(this), ""));
        bytes memory wArgs = abi.encode(address(this), kindArgs(3, address(this), ""));
        address taxIp = address(new ZetherTaxInnerProductVerifierBls12381(IZetherInnerProductVerifier(ip)));
        bytes[9] memory codes = [
            type(ZetherDisclosure).creationCode,
            type(ZetherStatements).creationCode,
            type(ZetherInnerProductVerifierBls12381).creationCode,
            abi.encodePacked(type(ZetherTransferVerifierBls12381).creationCode, ipArg),
            abi.encodePacked(type(ZetherBurnVerifierBls12381).creationCode, ipArg),
            abi.encodePacked(type(NormalZetherToken).creationCode, zArgs),
            abi.encodePacked(type(WrappedZetherToken).creationCode, wArgs),
            abi.encodePacked(type(ZetherTaxInnerProductVerifierBls12381).creationCode, ipArg),
            abi.encodePacked(type(ZetherTaxVerifierBls12381).creationCode, abi.encode(taxIp))
        ];
        Create2Probe probe = new Create2Probe();
        for (uint256 i; i < codes.length; ++i) {
            bytes memory code = codes[i];
            address a = probe.deploy(code, bytes32(uint256(7)));
            assertTrue(a != address(0), "deploys");
            assertLe(a.code.length, 131_072, "anvil --code-size-limit 131072 (CTR-GOV-19)");
            // F185: regular gas with the intrinsic and the calldata (the probe's call is a transaction), x 64/63 for the
            // deployer's call holding back 1/64; the EIP-8037 state gas (code deposit, the new account) comes apart
            Vm.Gas memory vg = vm.lastCallGas();
            uint256 txGas = vg.gasTotalUsed * 64 / 63;
            emit log_named_uint("deploy tx regular gas", txGas);
            emit log_named_uint("deploy tx state gas (EIP-8037)", uint256(int256(vg.gasStateUsed)));
            assertLt(
                txGas * 105 * 105 / 10_000, TX_GAS_CAP, "regular gas fits EIP-7825 with --gas-estimate-multiplier 105"
            );
            // C5-1: regular + state gas against the budget of the deploy gate (NET-EVM-0006): runtime x 1,530 + 2^24
            assertLe(
                txGas + uint256(int256(vg.gasStateUsed)),
                sizeBaseline("WrappedZetherToken") * 1530 + TX_GAS_CAP,
                "regular + state gas fits the deploy gate's budget"
            );
        }
    }

    // ------------------------------------------------------------------ zether-pool L2 Task 31 (ZAP-0009, ZAP-0080)

    /// The deploy publishes the release pool verifier set as `deps[4]` (`ENV_ZETHER_POOL`) of the four Zether kinds, its
    /// keys the committed release rows and the deploy's pins equal to them; a kind-2 token of the deployed catalogue with the pool's `DEFAULT` has it on, and
    /// its `mtxSelectors()` names no pool entry (the pre-pool list; `PoolViews.t.sol` checks `_uaAllowed`).
    function test_poolSetIsTheFifthDep() public {
        DeployHarness h = new DeployHarness();
        (OpenFactory f, string memory json) = h.deploy(ZUID, true, ska);
        address pool = vm.parseJsonAddress(json, ".zether_pool_verifier_set");
        string memory rows = vm.readFile(string.concat(vm.projectRoot(), "/../vectors/zether-pool/keys-release.json"));
        bytes memory pins = h.poolReleaseKeyDigests();
        assertEq(pins.length, 19 * 32);
        for (uint8 c; c < 19; ++c) {
            bytes32 d = vm.parseJsonBytes32(rows, string.concat("[", vm.toString(c), "].digest"));
            assertEq(sha256(IZetherPoolVerifier(pool).keyBytes(c)), d, "a release key");
            bytes32 pin;
            assembly ("memory-safe") {
                pin := mload(add(add(pins, 32), mul(c, 32)))
            }
            assertEq(pin, d, "the deploy's pin is the release row");
        }
        for (uint8 k = 2; k <= 3; ++k) {
            address[] memory d = f.tokenEnvOf(IOpenFactory.TokenKind(k), 1).deps;
            assertEq(d.length, 5, "five deps");
            assertEq(d[4], pool, "deps[ENV_ZETHER_POOL]");
            address[] memory r = f.tokenEnvOf(IOpenFactory.TokenKind(k + 8), 1).deps;
            assertEq(r.length, 7, "seven deps (ZTX-0025)");
            for (uint256 i; i < 5; ++i) {
                assertEq(r[i], d[i], "the base kind's five");
            }
            assertEq(r[5], _taxVerifier(h, json, r[2]), "deps[ENV_ZETHER_TAX]");
            address poolTax = _at(
                h,
                bytes.concat(
                    type(ZetherPoolTaxVerifier).creationCode,
                    abi.encode(address(ZetherTaxVerifierBls12381(r[5]).innerProduct()))
                )
            );
            assertEq(r[6], poolTax, "deps[ENV_ZETHER_POOL_TAX], on the same inner-product verifier");
            assertEq(vm.parseJsonAddress(json, ".zether_pool_tax_verifier"), poolTax);
        }
        IFactoryToken.TokenConfig memory c;
        (c.name, c.symbol, c.decimals, c.features) = ("Z", "Z", 6, 1 << GovernanceBits.PAYABLE);
        c.conf.shieldScale = 1;
        c.conf.maxShielded = 1 << 40;
        c.conf.zetherPool = IFactoryToken.ZetherPoolConfig(0, new uint64[](0), 0, false, 0, bytes32(0), 0);
        address t = f.createToken(IOpenFactory.TokenKind.NORMAL_ZETHER, 1, abi.encode(c), "zp");
        assertTrue(IZetherPool(t).poolOn(), "DEFAULT is on over the release set");
        (bytes4[] memory s,,) = IMetaTx(t).mtxSelectors();
        bytes4[6] memory pool_ = [
            IZetherPool.mtxPoolDepositPublic.selector,
            IZetherPool.mtxPoolDepositHidden.selector,
            IZetherPool.mtxPoolWithdraw.selector,
            IZetherPool.mtxPoolWithdrawHidden.selector,
            IZetherPool.mtxPoolRagequit.selector,
            IZetherPool.mtxPoolSetAspRoot.selector
        ];
        for (uint256 i; i < s.length; ++i) {
            for (uint256 k; k < pool_.length; ++k) {
                assertTrue(s[i] != pool_[k], "a pool entry on mtxSelectors");
            }
        }
    }

    /// ZTX-0025: the taxed verifier of the deploy, on its own inner-product verifier over the built `ip`; the second store's
    /// bytes are the prover's `blob_ext()`.
    function _taxVerifier(DeployHarness h, string memory json, address ip) internal view returns (address tv) {
        address taxIp = _at(h, bytes.concat(type(ZetherTaxInnerProductVerifierBls12381).creationCode, abi.encode(ip)));
        tv = _at(h, bytes.concat(type(ZetherTaxVerifierBls12381).creationCode, abi.encode(taxIp)));
        assertEq(vm.parseJsonAddress(json, ".zether_tax_inner_product_verifier_bls12381"), taxIp);
        assertEq(vm.parseJsonAddress(json, ".zether_tax_verifier_bls12381"), tv);
        string memory ext =
            vm.readFile(string.concat(vm.projectRoot(), "/../vectors/zether/generators_ext_bls12381.json"));
        assertEq(
            keccak256(ZetherTaxInnerProductVerifierBls12381(taxIp).generatorsExt()),
            vm.parseJsonBytes32(ext, ".blobExtKeccak"),
            "the second store is blob_ext()"
        );
    }

    /// The deploy refuses a pool verifier set that is not the release's before any env names it: a test-key set with no
    /// transcript, and a test-key set naming the release's transcript (its keys agree with its own pins, so only the
    /// deploy's key pins catch it: `PoolKeyDigest(0)`).
    function test_deployRefusesTestKeyPoolSet() public {
        DeployHarness h = new DeployHarness();
        h.setPoolSet(address(new PoolVerifierTwin(address(0x0b), address(0x0c), address(0x0f))));
        vm.expectRevert("pool verifier set: POOL_TRANSCRIPT_SHA256 is not the release's (ZAP-0009)");
        h.deploy(ZUID, true, ska);
        h = new DeployHarness();
        h.setPoolSet(address(new PoolTwinReleaseTranscript()));
        vm.expectRevert(abi.encodeWithSelector(IZetherPool.PoolKeyDigest.selector, uint8(0)));
        h.deploy(ZUID, true, ska);
    }

    /// ZAP-0080's fit check (Codex B-21) over a fixture table, on the whole transaction (review S-4): regular gas plus
    /// the intrinsic 15,000 and the calldata at its floor (64 a byte, at least the standard cost) against 2^24, and that
    /// plus state against the block. `fits` (16 M + 44 M with 100 calldata bytes at a 60 M block: the execution alone
    /// sits on the limit) is refused (old: accepted); `fitsTx`, smaller by the 21,400 of overhead, passes; one over 2^24
    /// with its overhead, one over the block, a missing row and a row without its calldata count are refused by name.
    function test_gasRowsFit() public {
        DeployHarness h = new DeployHarness();
        h.limitBlockGas(60_000_000);
        string memory table = string.concat(
            '{"fits_regular": 16000000, "fits_state": 44000000, "fits_calldata": 100,',
            ' "fitsTx_regular": 15978600, "fitsTx_state": 44000000, "fitsTx_calldata": 100,',
            ' "overcap_regular": 16755817, "overcap_state": 0, "overcap_calldata": 100,',
            ' "overblock_regular": 15978600, "overblock_state": 44000001, "overblock_calldata": 100,',
            ' "nocd_regular": 1, "nocd_state": 0}'
        );
        string[] memory r = new string[](1);
        r[0] = "fitsTx";
        h.checkGasRowsFit(table, r);
        r[0] = "fits";
        vm.expectRevert(
            "gas row fits: transaction 16021400 (regular 16000000 + intrinsic and calldata 21400) + state 44000000 does not fit TX_GAS_CAP 16777216 / block gas limit 60000000"
        );
        h.checkGasRowsFit(table, r);
        r[0] = "overcap";
        vm.expectRevert(
            "gas row overcap: transaction 16777217 (regular 16755817 + intrinsic and calldata 21400) + state 0 does not fit TX_GAS_CAP 16777216 / block gas limit 60000000"
        );
        h.checkGasRowsFit(table, r);
        r[0] = "overblock";
        vm.expectRevert(
            "gas row overblock: transaction 16000000 (regular 15978600 + intrinsic and calldata 21400) + state 44000001 does not fit TX_GAS_CAP 16777216 / block gas limit 60000000"
        );
        h.checkGasRowsFit(table, r);
        r[0] = "absent";
        vm.expectRevert("gas row absent: missing (sdk_gas)");
        h.checkGasRowsFit(table, r);
        r[0] = "nocd";
        vm.expectRevert("gas row nocd: missing (sdk_gas)");
        h.checkGasRowsFit(table, r);
    }

    /// Task 32 Step 4: the deploy's fit rows over the measured table: the largest-entry row is the largest pool entry row
    /// of `ZetherToken.json` on the deploy's own sums (review R1-3): its transaction gas (regular + the intrinsic 15,000 +
    /// 64 a calldata byte, `_checkGasRowsFit`'s) and that + state are each at least every pool row's; and every pool row
    /// passes the deploy's check on its own (2^24 and the block, each), so the deploy's two rows cover them all.
    function test_poolGasFitRowsAreTheLargest() public {
        DeployHarness h = new DeployHarness();
        string[] memory r = h.poolGasFitRows();
        string memory j = vm.readFile(string.concat(vm.projectRoot(), "/test/vectors/sdk_gas/ZetherToken.json"));
        (uint256 topTx, uint256 topAll) = _txAndBlock(j, r[1]);
        string[] memory keys = vm.parseJsonKeys(j, "$");
        string[] memory one = new string[](1);
        uint256 n;
        for (uint256 i; i < keys.length; ++i) {
            bytes memory k = bytes(keys[i]);
            if (k.length < 14 || keccak256(_slice(k, 14)) != keccak256("zether_mtxPool")) continue;
            if (_endsWith(k, "_regular") || _endsWith(k, "_state") || _endsWith(k, "_calldata")) continue;
            ++n;
            (uint256 tx_, uint256 all) = _txAndBlock(j, keys[i]);
            assertLe(tx_, topTx, string.concat(keys[i], ": transaction gas"));
            assertLe(all, topAll, string.concat(keys[i], ": transaction + state"));
            one[0] = keys[i];
            h.checkGasRowsFit(j, one);
        }
        assertGt(n, 10, "the pool rows");
        h.checkGasRowsFit(j, r);
        h.limitBlockGas(60_000_000);
        h.checkGasRowsFit(j, r); // a 60 M block takes both
        h.limitBlockGas(topAll - 1);
        vm.expectPartialRevert(bytes4(keccak256("Error(string)")));
        h.checkGasRowsFit(j, r);
    }

    /// `_checkGasRowsFit`'s two sums of row `k`: the transaction gas and that + state.
    function _txAndBlock(string memory j, string memory k) internal pure returns (uint256 tx_, uint256 all) {
        tx_ = vm.parseJsonUint(j, string.concat(".", k, "_regular")) + 15_000 + 64
            * vm.parseJsonUint(j, string.concat(".", k, "_calldata"));
        all = tx_ + vm.parseJsonUint(j, string.concat(".", k, "_state"));
    }

    function _slice(bytes memory b, uint256 n) internal pure returns (bytes memory o) {
        o = new bytes(n);
        for (uint256 i; i < n; ++i) {
            o[i] = b[i];
        }
    }

    function _endsWith(bytes memory b, bytes memory s) internal pure returns (bool) {
        if (b.length < s.length) return false;
        for (uint256 i; i < s.length; ++i) {
            if (b[b.length - s.length + i] != s[i]) return false;
        }
        return true;
    }
}
