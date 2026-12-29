// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {sizeBaseline, sizeBaselineRow} from "../../script/SizeBaseline.sol";
import {Test} from "forge-std/Test.sol";
import {Vm, VmSafe} from "forge-std/Vm.sol";
import {ChainUid} from "../../src/common/ChainUid.sol";
import {DeployHarness} from "../helpers/DeployHarness.sol";
import {PcStandIn} from "./MlDsaVerifyOnly.t.sol";
import {PqzSafety} from "../../src/pqz/PqzSafety.sol";
import {UAPrecompileProbe} from "../../script/UAPrecompileProbe.sol";
import {Bls12381} from "../../src/common/Bls12381.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {UARegistry} from "../../src/ua/UARegistry.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {SmartKeyAccountFactory} from "../../src/account/SmartKeyAccountFactory.sol";
import {GovernanceRouter} from "../../src/governance/GovernanceRouter.sol";
import {GovernanceBase} from "../../src/governance/GovernanceBase.sol";
import {OpenFactory} from "../../src/factory/OpenFactory.sol";

/// @notice `DeployBase` deploys UA registry generation 1 on every chain (CTR-UA-0022) with the per-chain kind set of
///         accounts.md §1.9: the precompile probe (`UAPrecompileProbe`: the kinds.json points outside the subgroup,
///         the registry's caps) gates the EIP-2537 kinds (`zether-bls12381` among them, on every chain: owner ruling 2026-10-31)
///         and `bls-bn254-minsig`.
/// The getters `DeployBase` checks on a `pqz-mlwe` verifier (a real one needs the PQZ precompile in its constructor).
contract PqzKeyVerifierGetters {
    address public constant PRECOMPILE = PqzSafety.PQZ;
    bytes32 public constant PROOF_SYSTEM_ID = PqzSafety.PQZL_ID;
}

/// The verifier getter both PQ verify wrappers carry (`MldsaVerifier`, `FndsaVerifier`): the candidate, 0 on the Solidity path.
interface IPqPrecompile {
    function PRECOMPILE() external view returns (address);
}

contract UADeployTest is Test {
    bytes32 constant UID = keccak256("scaas.ua3.deploy");
    uint16[12] internal EVERYWHERE =
        [0x0100, 0x0101, 0x0102, 0x0103, 0x0104, 0x0110, 0x0111, 0x0112, 0x0113, 0x0120, 0, 0];
    address ska = new SmartKeyAccountFactory(UID).IMPLEMENTATION();

    function _registry(uint256 chainId, bool hedera) internal returns (IUARegistry reg) {
        vm.chainId(chainId);
        DeployHarness h = new DeployHarness();
        (, string memory json) = h.deploy(UID, false, ska, hedera);
        reg = IUARegistry(vm.parseJsonAddress(json, ".ua_registry"));
    }

    function _kinds(IUARegistry reg, uint16[5] memory optional) internal view returns (bool[5] memory on) {
        for (uint256 i; i < 10; ++i) {
            assertTrue(reg.kindEnabled(EVERYWHERE[i]), "a kind every chain enables");
        }
        for (uint256 i; i < 5; ++i) {
            on[i] = reg.kindEnabled(optional[i]);
        }
    }

    /// Osaka has EIP-2537 and EIP-197: the probe passes both; under an EVM without EIP-2537 (`FOUNDRY_EVM_VERSION=cancun`)
    /// it reports `bls12381 = false`, as the registry's `Bls12381.isSupported` does. Its points are kinds.json's.
    function test_probe() public {
        (bool bls, bool bn) = abi.decode(address(new UAPrecompileProbe()).code, (bool, bool));
        assertEq(bls, Bls12381.isSupported());
        assertTrue(bn);
        string memory code = vm.toString(type(UAPrecompileProbe).creationCode);
        string memory j = vm.readFile("../vectors/ua/kinds.json");
        uint256[3] memory rows = [uint256(79), 85, 90];
        for (uint256 i; i < 3; ++i) {
            string memory row = string.concat(".invalid[", vm.toString(rows[i]), "]");
            assertEq(vm.parseJsonString(j, string.concat(row, ".reason")), "outside the subgroup");
            string memory kd = vm.toString(vm.parseJsonBytes(j, string.concat(row, ".keyData")));
            assertTrue(vm.indexOf(code, vm.replace(kd, "0x", "")) != type(uint256).max, "probe carries the row");
        }
    }

    /// Dev chain 31337: every kind this registry code has, `zether-bls12381` included (`zether-bn254` is in
    /// `legacy/ua6/`, UA-6 U10); budget 12 M; msig on.
    function test_devChain() public {
        IUARegistry reg = _registry(31337, false);
        bool[5] memory on = _kinds(reg, [uint16(0x0105), 0x0106, 0x0107, 0x0140, 0x0141]);
        assertTrue(on[0] && on[1] && on[2] && !on[3] && on[4]);
        assertEq(reg.verifyBudget(), 12_000_000);
        assertEq(reg.chainUid(), UID);
        assertEq(reg.generation(), 1);
        assertEq(reg.verifyCap(UAKinds.ED25519), 210_000);
        assertEq(reg.verifyCap(UAKinds.ZETHER_BLS12381), 70_000);
        assertTrue(reg.kindEnabled(UAKinds.BLS12381_MULTI), "bls12381-multi where the probe passes EIP-2537");
        assertEq(reg.verifyCap(UAKinds.BLS12381_MULTI), 330_000);
        assertFalse(reg.kindEnabled(UAKinds.PQZ_MLWE));
        _pq(reg, true);
        assertTrue(
            reg.kindEnabled(0x0134), "mldsa87: on the cache without a precompile (CTR-UA-39 Q1, owner 2026-11-15)"
        );
        assertEq(reg.verifyCap(0x0134), 8_850_000, "the cached cap");
    }

    /// Hedera's 10.5 M budget: the cached `mldsa87` fails the 75 % rule (its own test since bls-multi Task 7: a full deploy is
    /// ~1 G of EIP-8037 state gas for its harness).
    function test_mldsa87_hederaCacheFails() public {
        assertFalse(_registry(298, true).kindEnabled(0x0134), "Hedera: 8,850,000 > 75 % of 10.5 M");
    }

    /// MD-5 (owner 2026-11-15, F-5): an ML-DSA kind on the cache is enabled only where each part transaction fits the block
    /// (`DeployGas`, measured): `mldsa87`'s part 2 asks (10,730,000 + 34,848,810) x 1.05 = 47,857,750, so a block of one less
    /// disables it and one of exactly that enables it; `mldsa65` (45,687,694) and `mldsa44` (43,528,138) fit both; 200 M holds all.
    function test_mldsaCacheBlockGate() public {
        DeployHarness h = new DeployHarness();
        h.limitBlockGas(47_857_749);
        assertFalse(h.cacheFits(2), "mldsa87 under its largest part");
        assertTrue(h.cacheFits(1) && h.cacheFits(0));
        h.limitBlockGas(47_857_750);
        assertTrue(h.cacheFits(2), "mldsa87 at its largest part");
        h.limitBlockGas(45_687_693);
        assertFalse(h.cacheFits(1), "mldsa65 under its largest part");
        h.limitBlockGas(200_000_000);
        assertTrue(h.cacheFits(0) && h.cacheFits(1) && h.cacheFits(2));
    }

    /// P6c: the PQ signing kinds with the gen-1 caps on every chain whose budget holds them at ≤ 75 % (owner rulings
    /// 2026-10-31: no chain-id lock; 2026-11-15: 75 % instead of 66 %); the ML-DSA verifiers in Solidity (the expanded-key cache).
    function _pq(IUARegistry reg, bool on) internal view {
        uint64[4] memory caps = [uint64(4_250_000), 5_950_000, 2_500_000, 1_400_000];
        for (uint16 k = UAKinds.MLDSA44; k <= UAKinds.SLHDSA128S; ++k) {
            assertEq(reg.kindEnabled(k), on);
            assertEq(reg.verifyCap(k), on ? caps[k - UAKinds.MLDSA44] : 0);
            assertLe(uint256(reg.verifyCap(k)) * 100, uint256(reg.verifyBudget()) * 75);
        }
        // fndsa1024 (CTR-UA-0040): pure Solidity wherever its cap fits, the provisional 5,250,000
        assertEq(reg.kindEnabled(UAKinds.FNDSA1024), on, "fndsa1024");
        assertEq(reg.verifyCap(UAKinds.FNDSA1024), on ? 5_250_000 : 0);
        assertLe(uint256(reg.verifyCap(UAKinds.FNDSA1024)) * 100, uint256(reg.verifyBudget()) * 75);
    }

    /// Owner ruling 2026-10-31: no chain-id lock for any kind. Chain 22779, the mainnet 22777, the e2e's 31901 and an
    /// arbitrary id get every kind whose requirement the chain meets (here: the probe passes, the budget is 12 M).
    /// Hedera 298: `hederaNative`, budget 10.5 M, all four PQ kinds (75 % = 7.875 M ≥ `mldsa65`'s 5.95 M; not the cached `mldsa87`); no
    /// `zether-bls12381` (no Zether token on Hedera).
    function test_otherChains() public {
        IUARegistry rTestnet = _registry(22779, false);
        bool[5] memory on = _kinds(rTestnet, [uint16(0x0105), 0x0106, 0x0107, 0x0140, 0x0141]);
        assertTrue(on[0] && on[1] && on[2] && !on[3] && on[4]);
        _pq(rTestnet, true);
        assertFalse(rTestnet.kindEnabled(UAKinds.PQZ_MLWE));
        uint256[3] memory ids = [uint256(31901), 22777, 987654321];
        for (uint256 i; i < ids.length; ++i) {
            IUARegistry r = _registry(ids[i], false);
            on = _kinds(r, [uint16(0x0105), 0x0106, 0x0107, 0x0140, 0x0141]);
            assertTrue(on[0] && on[1] && on[2] && !on[3] && on[4]);
            _pq(r, true);
        }
    }

    /// `test_otherChains`'s Hedera row, its own test since bls-multi Task 7 (five deploys no longer fit one test's `gas_limit`).
    function test_otherChains_hedera() public {
        IUARegistry h = _registry(298, true);
        assertTrue(h.hederaNative());
        assertFalse(h.kindEnabled(UAKinds.ZETHER_BLS12381), "never on Hedera (CTR-ZTH-52)");
        assertEq(h.verifyBudget(), 10_500_000);
        _pq(h, true);
    }

    /// The 75 % rule at its boundary (CTR-UA-0023; owner 2026-11-15, was 66 % by the ruling of 2026-10-31: 7,920,000 at 12 M),
    /// integer-exact: 12 M allows 9,000,000, not one more; Hedera's 10.5 M allows 7,875,000 (so not the cached `mldsa87`'s
    /// 8,850,000). A threshold of 74 refuses 9,000,000, one of 76 admits 9,000,001: both caught here.
    function test_pqKindThreshold75() public {
        DeployHarness h = new DeployHarness();
        assertTrue(h.pqKindFits(9_000_000, 12_000_000));
        assertFalse(h.pqKindFits(9_000_001, 12_000_000));
        assertTrue(h.pqKindFits(7_875_000, 10_500_000));
        assertFalse(h.pqKindFits(7_875_001, 10_500_000));
        assertTrue(h.pqKindFits(8_850_000, 12_000_000), "mldsa87 cached at 12 M");
        assertFalse(h.pqKindFits(8_850_000, 10_500_000), "mldsa87 cached on Hedera");
        assertTrue(h.pqKindFits(5_950_000, 10_500_000), "mldsa65 on Hedera");
        assertTrue(h.pqKindFits(5_250_000, 7_000_000), "fndsa1024: the least budget that holds it");
        assertFalse(h.pqKindFits(5_250_000, 6_999_999));
    }

    /// A chain whose precompiles fail the probe gets none of the kinds that need them (never registrable but unusable).
    function test_probeFailureDisables() public {
        vm.chainId(31337);
        DeployHarness h = new DeployHarness();
        h.force(false, false);
        (, string memory json) = h.deploy(UID, false, ska, false);
        IUARegistry reg = IUARegistry(vm.parseJsonAddress(json, ".ua_registry"));
        bool[5] memory on = _kinds(reg, [uint16(0x0105), 0x0106, 0x0107, 0x0140, 0x0141]);
        assertTrue(!on[0] && !on[1] && !on[2] && !on[3] && !on[4], "none of these");
        _pq(reg, true); // the PQ kinds need no precompile
        // `DEPLOY_ZETHER` on a chain without EIP-2537 stops before deploying anything (CTR-ZTH-0052): ZETHER_NO_EIP2537
        h = new DeployHarness();
        h.force(false, true);
        vm.expectRevert(bytes(ZETHER_NO_EIP2537));
        h.deploy(UID, true, ska, false);
    }

    /// pq-kind-path KP-17's message (CTR-ZTH-0052, owner 2026-12-21).
    string internal constant ZETHER_NO_EIP2537 =
        "ZETHER_NO_EIP2537: DEPLOY_ZETHER where the probe does not pass EIP-2537 (BLS12-381 precompiles; CTR-ZTH-0052)";

    /// KP-17: `DEPLOY_ZETHER` where the probe fails EIP-2537 is refused `ZETHER_NO_EIP2537` before any creation of the run
    /// (the harness's creations counted); the passing probe deploys the Zether stack (the control). KP-18: without
    /// `DEPLOY_ZETHER` the failing probe is not refused by that name: the registry lacks `zether-bls12381` and the gen-1
    /// kind check passes (it ran in the deploy).
    function test_kp17_zether_no_eip2537_named() public {
        vm.chainId(31337);
        DeployHarness h = new DeployHarness();
        h.force(false, true);
        vm.startStateDiffRecording();
        (bool ok, bytes memory ret) =
            address(h).call(abi.encodeWithSignature("deploy(bytes32,bool,address,bool)", UID, true, ska, false));
        uint256 c = _creates(vm.stopAndReturnStateDiff(), address(h));
        assertFalse(ok, "refused");
        assertEq(ret, abi.encodeWithSignature("Error(string)", ZETHER_NO_EIP2537), "by name");
        assertEq(c, 0, "no creation of the run before it");
        h = new DeployHarness();
        h.force(false, true);
        (, string memory json) = h.deploy(UID, false, ska, false);
        assertFalse(IUARegistry(vm.parseJsonAddress(json, ".ua_registry")).kindEnabled(0x0141), "no zether-bls12381");
        h = new DeployHarness();
        (, json) = h.deploy(UID, true, ska, false);
        assertTrue(
            IUARegistry(vm.parseJsonAddress(json, ".ua_registry")).kindEnabled(0x0141), "control: the probe passes"
        );
    }

    /// `bls12381-multi` without EIP-2537 (spec 2026-11-19-bls12381-multi §7, ARCH-POS-0018; Q-SW1): on a chain other than Hedera the
    /// deploy refuses the kind (no verifier: no software BLS12-381 path is built) and names it in the deploy book, a case for the
    /// owner; where the probe passes, the book names the precompile path.
    function test_deploy_noEip2537_refuses0x0121_named() public {
        vm.chainId(31337);
        DeployHarness h = new DeployHarness();
        (, string memory json) = h.deploy(UID, false, ska, false);
        assertEq(vm.parseJsonString(json, ".ua_kind_0x0121"), "precompile: EIP-2537");
        h = new DeployHarness();
        h.force(false, false);
        (, json) = h.deploy(UID, false, ska, false);
        IUARegistry reg = IUARegistry(vm.parseJsonAddress(json, ".ua_registry"));
        assertFalse(reg.kindEnabled(UAKinds.BLS12381_MULTI));
        assertEq(
            vm.parseJsonString(json, ".ua_kind_0x0121"),
            "refused: no EIP-2537 and no software BLS12-381 path built (ARCH-POS-18): a case for the owner"
        );
    }

    /// Q-SW1 (owner 2026-11-19, ARCH-POS-0018's confirmation for this kind and chain): Hedera's profile disables `bls12381-multi`,
    /// whatever the probe answers, and the book says so.
    function test_deploy_hedera_0x0121Disabled() public {
        bool[2] memory probe = [true, false];
        for (uint256 i; i < 2; ++i) {
            vm.chainId(298);
            DeployHarness h = new DeployHarness();
            if (!probe[i]) h.force(false, false);
            (, string memory json) = h.deploy(UID, false, ska, true);
            IUARegistry reg = IUARegistry(vm.parseJsonAddress(json, ".ua_registry"));
            assertFalse(reg.kindEnabled(UAKinds.BLS12381_MULTI));
            assertEq(
                vm.parseJsonString(json, ".ua_kind_0x0121"),
                "disabled: Hedera, owner-confirmed 2026-11-19 (Q-SW1, ARCH-POS-18)"
            );
        }
    }

    /// C5-1 (NET-EVM-0006): a release deploys only where the chain's block gas limit covers its state gas (1,530 per byte
    /// of runtime, size-baseline/) plus the 2^24 regular-gas cap; the deploy refuses before sending otherwise.
    function test_C5_1_releaseNeedsABlockGasLimit() public {
        DeployHarness h = new DeployHarness();
        uint256 plain = sizeBaseline("NormalToken") * 1530 + 16_777_216;
        uint256 conf = sizeBaseline("WrappedPqzToken") * 1530 + 16_777_216;
        assertEq(h.gasNeed("NormalToken"), plain);
        assertEq(h.gasNeed("WrappedPqzToken"), conf);
        assertLt(plain, 80_000_000, "plain kinds: about 75 M");
        // T66b (the window closed): WrappedPqzToken's row 62,022 -> 24,314 B, its gate 111.7 M -> 54.0 M: under 60 M
        assertLt(conf, 60_000_000, "confidential kinds: about 54 M");
        // a contract over the EIP-170 limit is priced at its baseline size (SCaaSDex since the DEX round)
        assertEq(h.gasNeed("SCaaSDex"), sizeBaseline("SCaaSDex") * 1530 + 16_777_216);
        // a contract under the EIP-170 limit is not in the baseline: priced at 24,576 B
        (bool uniRow,) = sizeBaselineRow("UniswapExecutor");
        assertFalse(uniRow);
        assertEq(h.gasNeed("UniswapExecutor"), uint256(24_576) * 1530 + 16_777_216);
        // T66b: an Ethereum-like 60 M block holds the largest confidential release (it could not before the split); one
        // gas below its need is refused by name
        h.checkGas("WrappedPqzToken", 60_000_000);
        vm.expectRevert(
            bytes(
                string.concat(
                    "block gas limit ",
                    vm.toString(conf - 1),
                    " < ",
                    vm.toString(conf),
                    " needed to deploy the WrappedPqzToken release (NET-EVM-06)"
                )
            )
        );
        h.checkGas("WrappedPqzToken", conf - 1);
        h.checkGas("WrappedPqzToken", conf);
        // the gate reads the chain's block gas limit (at the SCaaS testnet's declared code limit, GD-4: WrappedPqzToken
        // is above EIP-7954's 65,536 B, the default)
        h.limitCode(131_072);
        if (block.gaslimit < conf) vm.expectRevert();
        h.requireGas("WrappedPqzToken");
    }

    /// U8S-D9 (owner 2026-10-31, option (a)): a gen-1 registry built in-test with the EIP-2537 kinds given (verifier: any
    /// code), budget 12 M. `bls12381-multi` goes with `zether-bls12381` (both: EIP-2537, not on Hedera); `_gen1m` sets it apart.
    function _gen1(bool schnorrBls, bool blsMinSig, bool zether, bool hedera) internal returns (IUARegistry) {
        return _gen1m(schnorrBls, blsMinSig, zether, hedera, zether);
    }

    function _gen1m(bool schnorrBls, bool blsMinSig, bool zether, bool hedera, bool multi)
        internal
        returns (IUARegistry)
    {
        UARegistry.KindConfig[] memory k = new UARegistry.KindConfig[](4);
        uint256 n;
        if (schnorrBls) k[n++] = UARegistry.KindConfig(UAKinds.SCHNORR_BLS12381, address(this), 70_000, false, 0);
        if (blsMinSig) k[n++] = UARegistry.KindConfig(UAKinds.BLS12381_MINSIG, address(this), 200_000, false, 0);
        if (zether) k[n++] = UARegistry.KindConfig(UAKinds.ZETHER_BLS12381, address(this), 70_000, false, 0);
        if (multi) k[n++] = UARegistry.KindConfig(UAKinds.BLS12381_MULTI, address(this), 330_000, false, 0);
        assembly ("memory-safe") {
            mstore(k, n)
        }
        return IUARegistry(address(new UARegistry(UID, address(0), hedera, 12_000_000, 1 << 24, address(0), true, k)));
    }

    function _missing(string memory kind) internal pure returns (bytes memory) {
        return bytes(string.concat("gen-1 registry: EIP-2537 kind ", kind, " the probe passes is missing"));
    }

    /// The probe passes EIP-2537 and the registry lacks `zether-bls12381` 0x0141 (not Hedera): refused; all three: passes.
    function test_gen1KindGate_refusesMissingZether() public {
        DeployHarness h = new DeployHarness();
        IUARegistry reg = _gen1(true, true, false, false);
        vm.expectRevert(_missing("0x0141"));
        h.checkGen1Kinds(reg, true, false);
        h.checkGen1Kinds(_gen1(true, true, true, false), true, false);
    }

    /// The probe passes EIP-2537 and the registry lacks `bls12381-multi` 0x0121 (not Hedera): refused, naming it; on Hedera not
    /// required (disabled there, owner-confirmed 2026-11-19, Q-SW1).
    function test_gen1KindGate_refusesMissing0121() public {
        DeployHarness h = new DeployHarness();
        IUARegistry reg = _gen1m(true, true, true, false, false);
        vm.expectRevert(_missing("0x0121"));
        h.checkGen1Kinds(reg, true, false);
        h.checkGen1Kinds(_gen1m(true, true, true, false, true), true, false);
        h.checkGen1Kinds(_gen1m(true, true, false, true, false), true, true);
    }

    /// Without `schnorr-bls12381` 0x0105 or without `bls12381-minsig` 0x0106: refused, naming the kind.
    function test_gen1KindGate_refusesMissingSchnorrBls() public {
        DeployHarness h = new DeployHarness();
        IUARegistry reg = _gen1(false, true, true, false);
        vm.expectRevert(_missing("0x0105"));
        h.checkGen1Kinds(reg, true, false);
        reg = _gen1(true, false, true, false);
        vm.expectRevert(_missing("0x0106"));
        h.checkGen1Kinds(reg, true, false);
    }

    /// Owner 2026-11-15: a gen-1 registry with `pqz-mlwe` 0x0142 or not (verifier: any code).
    function _gen1Pq(bool pqz) internal returns (IUARegistry) {
        UARegistry.KindConfig[] memory k = new UARegistry.KindConfig[](pqz ? 1 : 0);
        if (pqz) {
            // CTR-UA-0043 (core-l0 CPZ-5): the 0x0142 verifier answers the build's PQZL id
            vm.mockCall(address(this), abi.encodeWithSignature("PROOF_SYSTEM_ID()"), abi.encode(PqzSafety.PQZL_ID));
            k[0] = UARegistry.KindConfig(UAKinds.PQZ_MLWE, address(this), 4_500_000, false, 0);
        }
        return IUARegistry(address(new UARegistry(UID, address(0), false, 12_000_000, 1 << 24, address(0), true, k)));
    }

    /// Owner 2026-11-15: the chain answers the `PQZ` self-test and the registry lacks `pqz-mlwe` 0x0142: refused, naming the
    /// kind; with it: passes; a chain whose probe fails (anvil) requires nothing. The ML-DSA part of this gate (a probe of the
    /// chain's ML-DSA precompile) is in `legacy/fndsa-precompile/` (FP-9: the chain profile decides each PQ verify kind).
    function test_gen1KindGate_pqKinds() public {
        DeployHarness h = new DeployHarness();
        IUARegistry none = _gen1Pq(false);
        vm.expectRevert(
            bytes(
                "gen-1 registry: PQ precompile kind 0x0142 the probe passes is missing (PQZ_KEY_VERIFIER: deploy.sh evm's pq-verifiers step)"
            )
        );
        h.checkGen1Kinds(none, false, false, true);
        h.checkGen1Kinds(_gen1Pq(true), false, false, true); // control: there
        h.checkGen1Kinds(none, false, false, false); // the probe fails: nothing required
    }

    /// The probe does not pass EIP-2537: nothing is required (Hedera or not).
    function test_gen1KindGate_noBlsPasses() public {
        DeployHarness h = new DeployHarness();
        h.checkGen1Kinds(_gen1(false, false, false, false), false, false);
        h.checkGen1Kinds(_gen1(false, false, false, true), false, true);
    }

    /// Hedera: no Zether token can exist there (`ZetherLayer`), so 0x0141 is not required; 0x0105 / 0x0106 still are.
    function test_gen1KindGate_hederaExempts0141() public {
        DeployHarness h = new DeployHarness();
        h.checkGen1Kinds(_gen1(true, true, false, true), true, true);
        IUARegistry reg = _gen1(false, true, false, true);
        vm.expectRevert(_missing("0x0105"));
        h.checkGen1Kinds(reg, true, true);
    }

    /// `_deployUARegistry` runs the gate on the registry it deployed (dev chain 31337: passes, `test_devChain` unchanged).
    /// The registry's CREATE2 address is learnt from a first deploy, then the state is reverted and the deploy repeated.
    function test_gen1KindGate_deployPathRunsIt() public {
        uint256 s = vm.snapshotState();
        address reg = address(_registry(31337, false));
        vm.revertToState(s);
        vm.expectCall(reg, abi.encodeCall(IUARegistry.generation, ()));
        vm.expectCall(reg, abi.encodeCall(IUARegistry.kindEnabled, (UAKinds.SCHNORR_BLS12381)));
        vm.expectCall(reg, abi.encodeCall(IUARegistry.kindEnabled, (UAKinds.BLS12381_MINSIG)));
        vm.expectCall(reg, abi.encodeCall(IUARegistry.kindEnabled, (UAKinds.ZETHER_BLS12381)));
        assertEq(address(_registry(31337, false)), reg);
    }

    /// NET-EVM-0006: the registry and each of its libraries have the gate of a release (typed-signing R2; T66b 3.1b: two
    /// libraries; owner 2026-11-19: three, `UARegistryRegLib` split from the core; owner 2026-12-06: four, + `UARegistryPayLib`):
    /// the deploy refuses one below each figure, in the deploy's order (the registry, `UARegistryCoreLib`, `UARegistryAuxLib`,
    /// `UARegistryRegLib`, `UARegistryPayLib`), and goes through at
    /// the largest gate of a plain deploy (the libraries', `NormalToken`'s and the DEX's, whichever is largest).
    function test_registryDeployGate() public {
        DeployHarness h = new DeployHarness();
        uint256 need = h.gasNeed("UARegistry");
        uint256 lib = h.gasNeed("UARegistryCoreLib");
        uint256 key = h.gasNeed("UARegistryAuxLib");
        uint256 rl = h.gasNeed("UARegistryRegLib");
        uint256 pl = h.gasNeed("UARegistryPayLib");
        assertEq(need, sizeBaseline("UARegistry") * 1530 + 16_777_216);
        assertEq(lib, sizeBaseline("UARegistryCoreLib") * 1530 + 16_777_216);
        assertEq(key, sizeBaseline("UARegistryAuxLib") * 1530 + 16_777_216);
        assertEq(rl, sizeBaseline("UARegistryRegLib") * 1530 + 16_777_216);
        assertEq(pl, sizeBaseline("UARegistryPayLib") * 1530 + 16_777_216);
        // multi-gen-verify Task 8 moved the PQZ readers out of the Aux library (35,670 -> 33,858 B): all three libraries (core
        // 23,465, registration 31,665, Aux 33,858 B) are now below the registry (35,166 B), whose gate is checked first, so
        // theirs are implied by it (was, after the split: the Aux library above the registry, the next gate refused)
        // CTR-UA-0074 (owner 2026-11-25): `msigAt` and two `pure` views moved in, the Aux library (35,099 B) is above the registry
        // (35,069 B) again and is the next gate refused, as after the split
        assertLt(lib, need);
        // Task 25c: the entries' loop moved the registration library (34,503 B) above the registry (34,346 B); the Aux library,
        // deployed before it, is still the next gate refused
        // CTR-UA-0078: the rotation lists' forwarders moved the registry (34,386 -> 34,745 B) above the registration library
        // (34,591 B) again, whose gate is then implied by the registry's; the Aux library (35,327 B) is still the next refused
        // CTR-UA-0079: the KEM key check moved the registration library (34,956 B) above the registry (34,745 B); the Aux library
        // (35,654 B), deployed before it, is still the next gate refused and implies the registration library's
        assertGt(rl, need);
        assertLt(rl, key);
        assertLt(pl, need); // Task 25-0: the registry 35,049 -> 32,334 B, the Aux library (35,152 B) still above it
        assertGt(key, need);
        _refused(h, need - 1, need, "UARegistry");
        _refused(h, need, key, "UARegistryAuxLib");
        uint256 top = key;
        uint256 token = h.gasNeed("NormalToken");
        uint256 dex = h.gasNeed("SCaaSDex");
        if (token > top) top = token;
        if (dex > top) top = dex;
        h.limitBlockGas(top);
        h.deploy(UID, false, ska);
    }

    /// Plan T11 (CTR-GOV-0015 Change): the chain's `GovernanceRouter` is deployed before the releases, on the chain's registry
    /// and `chain_uid`; chain-neutral releases (plan T72): it is the factory's one-time `govRouter` (every clone's env), and
    /// a release carries none: `NORMAL`, the DEX, both Zether kinds.
    function test_govRouterBeforeTheReleases() public {
        vm.chainId(31337);
        DeployHarness h = new DeployHarness();
        (OpenFactory f, string memory json) = h.deploy(UID, true, ska);
        GovernanceRouter r = GovernanceRouter(vm.parseJsonAddress(json, ".governance_router"));
        assertGt(address(r).code.length, 0);
        assertEq(r.chainUid(), UID);
        assertEq(r.registry(), vm.parseJsonAddress(json, ".ua_registry"));
        string[4] memory impls = [
            "implementation_normal",
            "dex_implementation",
            "implementation_normal_zether_bls12381",
            "implementation_wrapped_zether_bls12381"
        ];
        for (uint256 i; i < 4; ++i) {
            address impl = vm.parseJsonAddress(json, string.concat(".", impls[i]));
            assertEq(GovernanceBase(impl).GOV_ROUTER(), address(0), impls[i]);
        }
        assertEq(f.govRouter(), address(r), "the factory's router");
    }

    function _refused(DeployHarness h, uint256 limit, uint256 need, string memory name) internal {
        h.limitBlockGas(limit);
        vm.expectRevert(
            bytes(
                string.concat(
                    "block gas limit ",
                    vm.toString(limit),
                    " < ",
                    vm.toString(need),
                    " needed to deploy the ",
                    name,
                    " release (NET-EVM-06)"
                )
            )
        );
        h.deploy(UID, false, ska);
    }

    // ----- later-generation mode (spec 2026-11-19-registry-verify-only-kinds §9, X1, M9, M10 d, W5; plan Task 13 Step 1) -----
    // Red until `DeployHarness.deployGen(bytes32 uid, address ska, string book)` exists: it deploys generation n + 1 over the
    // book's latest registry and returns (registry, json); a refusal reverts with its name. Called by name so the suite
    // compiles before it is built.

    function _gen(DeployHarness h, string memory book) internal returns (bool ok, bytes memory ret) {
        (ok, ret) = address(h).call(abi.encodeWithSignature("deployGen(bytes32,address,string)", UID, ska, book));
    }

    /// A book of `generations` generations (gen 1 from the harness), `extra` JSON fields appended.
    function _book(DeployHarness h, string memory extra) internal returns (string memory) {
        (, string memory json) = h.deploy(UID, false, ska, false);
        address r = vm.parseJsonAddress(json, ".ua_registry");
        return string.concat(
            '{"ua_registry":"',
            vm.toString(r),
            '","ua_registry_codehash":"',
            vm.toString(r.codehash),
            '",',
            '"tx_gas_cap":16777216',
            extra,
            "}"
        );
    }

    /// `extra` fields appended to a flat book.
    function _add(string memory b, string memory extra) internal pure returns (string memory) {
        return vm.replace(b, "}", string.concat(extra, "}"));
    }

    function _named(DeployHarness h, string memory book, string memory name) internal {
        (bool ok, bytes memory ret) = _gen(h, book);
        assertFalse(ok, name);
        assertTrue(vm.contains(string(ret), name), name);
    }

    /// Gen 1 with `pqz-mlwe` 0x0142 (a stand-in with the getters `DeployBase` checks).
    function _pqzHarness() internal returns (DeployHarness h) {
        h = new DeployHarness();
        h.setPqz(false, address(new PqzKeyVerifierGetters()));
    }

    function test_deploy_notLatest_GEN_NOT_LATEST() public {
        DeployHarness h = new DeployHarness();
        _named(h, _book(h, ',"ua_registry_latest":"0x00000000000000000000000000000000000000aa"'), "GEN_NOT_LATEST");
    }

    function test_deploy_notLatest_ownerOverride() public {
        DeployHarness h = new DeployHarness();
        (bool ok,) = _gen(
            h,
            _book(
                h,
                ',"ua_registry_latest":"0x00000000000000000000000000000000000000aa","owner_override_GEN_NOT_LATEST":"owner: reason"'
            )
        );
        assertTrue(ok, "the owner's override recorded in the book");
    }

    function test_deploy_gen17_GEN_DEPTH() public {
        DeployHarness h = new DeployHarness();
        _named(h, _book(h, ',"ua_registry_generation":16'), "GEN_DEPTH");
    }

    function test_deploy_walkMismatch_codeHash() public {
        DeployHarness h = new DeployHarness();
        string memory b = _book(h, "");
        b = vm.replace(b, vm.parseJsonString(b, ".ua_registry_codehash"), vm.toString(bytes32(uint256(1))));
        _named(h, b, "GEN_WALK_MISMATCH");
    }

    function test_deploy_omits0142_GEN_PQZ_OMITTED() public {
        DeployHarness h = _pqzHarness();
        string memory b = _book(h, "");
        (bool ok, bytes memory ret) = _gen(h, b);
        assertTrue(ok, "positive control: 0x0142 carried");
        (address r,) = abi.decode(ret, (address, string));
        assertTrue(UARegistry(r).kindEnabled(UAKinds.PQZ_MLWE) && !UARegistry(r).verifyOnly(UAKinds.PQZ_MLWE));
        h = _pqzHarness();
        _named(h, _book(h, ',"gen_pqz":false'), "GEN_PQZ_OMITTED");
    }

    function test_deploy_omits0142_ownerOverride() public {
        DeployHarness h = _pqzHarness();
        (bool ok, bytes memory ret) =
            _gen(h, _book(h, ',"gen_pqz":false,"owner_override_GEN_PQZ_OMITTED":"owner: reason"'));
        assertTrue(ok);
        (address r,) = abi.decode(ret, (address, string));
        assertFalse(UARegistry(r).kindEnabled(UAKinds.PQZ_MLWE));
    }

    function test_deploy_txGasCap_fromProbe() public {
        DeployHarness h = new DeployHarness();
        string memory b = vm.replace(_book(h, ""), '"tx_gas_cap":16777216', '"tx_gas_cap":30000000');
        (bool ok, bytes memory ret) = _gen(h, b);
        assertTrue(ok);
        (address r,) = abi.decode(ret, (address, string));
        assertEq(UARegistry(r).txGasCap(), 30_000_000);
        _named(h, vm.replace(b, ',"tx_gas_cap":30000000', ""), "GEN_TX_CAP_UNKNOWN");
    }

    /// Task 21 review P2-2: the book of the next generation exists (the line moved past this predecessor): GEN_NOT_LATEST without
    /// any hand-written field; with the owner's override recorded, deployed.
    function test_deploy_newerGenBook_GEN_NOT_LATEST() public {
        DeployHarness h = new DeployHarness();
        string memory b = _book(h, "");
        h.setNewerBook(true);
        _named(h, b, "GEN_NOT_LATEST");
        (bool ok,) = _gen(h, _add(b, ',"owner_override_GEN_NOT_LATEST":"owner: reason"'));
        assertTrue(ok, "the owner's override");
    }

    // ----- fndsa-precompile FP-16 (pool L2 plan Task U2): the Draft probe and the verify-only carry, refused by name -----

    /// A book entry naming a verify-only verifier (its fields as the moved `pq_verifiers.py verify-only` printed them).
    function _voEntry(uint16 kind) internal pure returns (string memory) {
        return string.concat(
            ',"gen_verify_only":[{"kind":',
            vm.toString(kind),
            ',"verifier":"0x00000000000000000000000000000000000000aa","cap":250000,"keyForm":0,"differential":"ok 0x00000000000000000000000000000000000000aa"}]'
        );
    }

    bytes32 internal constant G_COPY = keccak256("scaas.test.copy-genesis");
    bytes32 internal constant G_OTHER = keccak256("scaas.test.other-genesis");

    /// A run-time profile row keyed to `chainId` and `genesis`, with `probe_draft_precompiles` set.
    function _draftProfile(uint256 chainId, bytes32 genesis) internal pure returns (string memory) {
        return string.concat(
            '{"chainId":',
            vm.toString(chainId),
            ',"genesisHash":"',
            vm.toString(genesis),
            '","probe_draft_precompiles":true}'
        );
    }

    /// `deployRegistry` on chain `chainId` whose block 0 is `genesis` (its word `ChainUid.derive`), with the run-time profile
    /// `profile`; whether it succeeded with the revert data, and how many creations the harness made in it, reverted or not
    /// (forge's own library deployments through the CREATE2 deployer are not the harness's).
    function _regWithProfile(uint256 chainId, bytes32 genesis, string memory profile)
        internal
        returns (bool ok, bytes memory ret, uint256 creates)
    {
        vm.chainId(chainId);
        DeployHarness h = new DeployHarness();
        h.setRuntimeProfile(profile);
        vm.startStateDiffRecording();
        (ok, ret) = address(h).call(abi.encodeCall(DeployHarness.deployRegistry, (ChainUid.derive(genesis, chainId))));
        creates = _creates(vm.stopAndReturnStateDiff(), address(h));
    }

    function _creates(Vm.AccountAccess[] memory acc, address by) internal pure returns (uint256 n) {
        for (uint256 i; i < acc.length; ++i) {
            if (acc[i].kind == VmSafe.AccountAccessKind.Create && acc[i].accessor == by) ++n;
        }
    }

    function _draftRefused(bool ok, bytes memory ret, uint256 creates, string memory what) internal pure {
        assertFalse(ok, what);
        assertTrue(vm.contains(string(ret), "DRAFT_PROBE_UNAVAILABLE"), what);
        assertEq(creates, 0, string.concat(what, ": no registry transaction (no creation before the refusal)"));
    }

    /// FP-16: a profile with `probe_draft_precompiles` is refused by name before any registry transaction, no Draft address
    /// called (a stand-in answering the probe at each); the same profile without the flag deploys (positive control).
    function test_draft_flag_refused_no_registry_tx() public {
        for (uint256 i; i < 3; ++i) {
            _ownStandInAt(address(uint160(0x12 + i)), i);
            vm.expectCall(address(uint160(0x12 + i)), bytes(""), 0);
        }
        (bool ok, bytes memory ret, uint256 acc) = _regWithProfile(31337, G_COPY, _draftProfile(31337, G_COPY));
        _draftRefused(ok, ret, acc, "the Draft flag");
        string memory clean = vm.replace(_draftProfile(31337, G_COPY), ',"probe_draft_precompiles":true', "");
        (ok,, acc) = _regWithProfile(31337, G_COPY, clean);
        assertTrue(ok, "positive control: the profile without the flag");
        assertGt(acc, 0, "positive control: the registry deployed");
    }

    /// Controller call 19: a profile with the chain's id and another block-zero hash is not used (the table alone: no flag,
    /// deployed); the control, the same profile keyed to the chain's own hash, is used (refused by its flag).
    function test_runtime_profile_other_genesis_unused() public {
        (bool ok,,) = _regWithProfile(31337, G_COPY, _draftProfile(31337, G_OTHER));
        assertTrue(ok, "another block-zero hash: not used");
        (bool ok2, bytes memory ret, uint256 acc) = _regWithProfile(31337, G_COPY, _draftProfile(31337, G_COPY));
        _draftRefused(ok2, ret, acc, "control: the chain's own hash");
    }

    /// L-2: a chain `chain-uids.json` lists (the SCaaS testnet, its row without the flag) with a profile keyed to its own id
    /// and block-zero hash whose content conflicts with the row: the row decides; the control is the unlisted copy, whose
    /// profile is used.
    function test_runtime_profile_listed_chain_unused() public {
        string memory t = vm.readFile("./chain-uids.json");
        assertEq(vm.parseJsonUint(t, ".chains[0].chainId"), 22779, "the table's first row is the SCaaS testnet");
        assertFalse(vm.keyExistsJson(t, ".chains[0].probe_draft_precompiles"), "its row sets no Draft flag");
        bytes32 g = vm.parseJsonBytes32(t, ".chains[0].genesisHash");
        assertEq(ChainUid.derive(g, 22779), vm.parseJsonBytes32(t, ".chains[0].chainUid"), "the row's word");
        // the row lists the three ML-DSA kinds as active (FP-9): their wrappers as the chain step leaves them (the Falcon kinds'
        // listed activation is after this block: Solidity)
        vm.chainId(22779);
        DeployHarness w = new DeployHarness();
        _wrap(w, 0);
        _wrap(w, 1);
        _wrap(w, 2);
        (bool ok,,) = _regWithProfile(22779, g, _draftProfile(22779, g));
        assertTrue(ok, "a listed chain: its row alone");
        (bool ok2, bytes memory ret, uint256 acc) = _regWithProfile(31337, G_COPY, _draftProfile(31337, G_COPY));
        _draftRefused(ok2, ret, acc, "control: the unlisted copy");
    }

    /// R-4: a chain id outside `_isTestChain`'s list that `chain-uids.json` does not list, a profile keyed to its own id and
    /// block-zero hash: not used; the control, the same content keyed to a test chain id, is used.
    function test_runtime_profile_production_chain_unused() public {
        uint256 prod = 4_242_424_242;
        assertFalse(new DeployHarness().isTestChain(prod), "not a test chain");
        (bool ok,,) = _regWithProfile(prod, G_COPY, _draftProfile(prod, G_COPY));
        assertTrue(ok, "a production chain id: not used");
        (bool ok2, bytes memory ret, uint256 acc) = _regWithProfile(31337, G_COPY, _draftProfile(31337, G_COPY));
        _draftRefused(ok2, ret, acc, "control: a test chain id");
    }

    /// FP-16: a book with a `gen_verify_only` entry is refused by name before any registry transaction; the same book without
    /// it deploys (positive control).
    function test_book_with_gen_verify_only_refused() public {
        DeployHarness h = new DeployHarness();
        string memory b = _book(h, "");
        vm.startStateDiffRecording();
        (bool ok, bytes memory ret) = _gen(h, _add(b, _voEntry(UAKinds.MLDSA65)));
        uint256 acc = _creates(vm.stopAndReturnStateDiff(), address(h));
        assertFalse(ok);
        assertTrue(vm.contains(string(ret), "VERIFY_ONLY_UNAVAILABLE"), "named");
        assertEq(acc, 0, "no registry transaction");
        (ok,) = _gen(h, _add(b, ',"gen_verify_only":[]'));
        assertTrue(ok, "positive control: an empty list");
    }

    /// FP-16: a later generation over an ML-DSA holder and over a Falcon holder forwards each kind to it (no verifier of
    /// its own, the walk's home the predecessor), also where the chain has an eligible own backend (a stand-in answering
    /// mldsa65's probe at its own address); `msig` is carried in full and `0x0142` from the home, unchanged.
    function test_later_generation_forwards_falcon_and_mldsa() public {
        vm.chainId(31337);
        DeployHarness h = _pqzHarness();
        string memory b = _book(h, "");
        address g1 = vm.parseJsonAddress(b, ".ua_registry");
        _ownStandInAt(address(0x5CAa0013), 1); // an eligible own backend for mldsa65 by the time of the later generation
        (bool ok, bytes memory ret) = _gen(h, b);
        assertTrue(ok, "deployGen");
        (address r, string memory json) = abi.decode(ret, (address, string));
        uint16[5] memory pq = [UAKinds.MLDSA44, UAKinds.MLDSA65, UAKinds.MLDSA87, UAKinds.FNDSA512, UAKinds.FNDSA1024];
        for (uint256 i; i < 5; ++i) {
            if (!UARegistry(g1).kindEnabled(pq[i])) continue;
            assertFalse(UARegistry(r).kindEnabled(pq[i]), "no verifier here");
            assertEq(UARegistry(r).verifierOf(pq[i]), address(0), "no verify-only verifier");
            assertEq(UARegistry(r).kindHome(pq[i]), g1, "forwarded to the holder");
        }
        assertTrue(
            UARegistry(g1).kindEnabled(UAKinds.MLDSA65) && UARegistry(g1).kindEnabled(UAKinds.FNDSA512), "holders"
        );
        assertTrue(UARegistry(r).kindEnabled(UAKinds.MSIG) && UARegistry(r).kindHome(UAKinds.MSIG) == r, "msig in full");
        assertEq(
            UARegistry(r).verifierOf(UAKinds.PQZ_MLWE),
            UARegistry(g1).verifierOf(UAKinds.PQZ_MLWE),
            "0x0142 from the home"
        );
        assertTrue(vm.keyExistsJson(json, ".verify_only"), "the book's verify_only field");
        assertEq(vm.parseJsonKeys(json, ".verify_only").length, 0, "empty");
    }

    /// A stand-in at `at` answering ML-DSA level `i`'s KAT probe (valid 1, every other input 0).
    function _ownStandInAt(address a, uint256 i) internal {
        string memory k = string.concat(".kinds.mldsa", ["44", "65", "87"][i], ".eip8355_probe_valid");
        vm.etch(a, address(new PcStandIn()).code);
        PcStandIn(a)
            .set(keccak256(vm.parseJsonBytes(vm.readFile("../vectors/ua/pq_kat.json"), k)), new bytes[](0), 0, 0);
    }

    // ---------------------------------------------------------------- Task U3: DeployBase decides each PQ verify kind (FP-9)

    bytes32 internal constant G_U3 = keccak256("scaas.pool-l2.u3.genesis");
    bytes32 internal constant U3_SALT = keccak256("scaas.deploy.v1");
    address internal constant U3_DEPLOYER = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    /// `DeployBase._pqKinds`' order: the three ML-DSA levels, then the two Falcon degrees.
    string[5] internal PQN = ["mldsa44", "mldsa65", "mldsa87", "fndsa512", "fndsa1024"];
    uint16[5] internal PQK = [uint16(0x0130), 0x0131, 0x0134, 0x0132, 0x0135];

    /// NET-EVM-0015: the chain's own precompile of kind `j` (`0x…5caa0012` to `…0014`, `0x…5caa0015`, `…0016`).
    function _ownPc(uint256 j) internal pure returns (address) {
        return address(uint160(j < 3 ? 0x5caa0012 + j : 0x5caa0015 + j - 3));
    }

    function _listing(uint256 j, address a, uint256 act) internal view returns (string memory) {
        return string.concat('"', PQN[j], '":{"address":"', vm.toString(a), '","activation":', vm.toString(act), "}");
    }

    /// The kinds of `mask` (bit j) listed at their own address, active from `act`.
    function _listOwn(uint256 mask, uint256 act) internal view returns (string memory l) {
        for (uint256 j; j < 5; ++j) {
            if ((mask >> j) & 1 == 0) continue;
            l = bytes(l).length == 0 ? _listing(j, _ownPc(j), act) : string.concat(l, ",", _listing(j, _ownPc(j), act));
        }
    }

    /// A run-time test profile keyed to `chainId` and `G_U3` (FP-9 "Test profiles"): `keepsOwnPrecompiles` and the listings.
    function _u3Profile(uint256 chainId, bool keeps, string memory listings) internal pure returns (string memory) {
        return string.concat(
            '{"chainId":',
            vm.toString(chainId),
            ',"genesisHash":"',
            vm.toString(G_U3),
            '","keepsOwnPrecompiles":',
            keeps ? "true" : "false",
            ',"ownPrecompiles":{',
            listings,
            "}}"
        );
    }

    function _u3Harness(uint256 chainId, string memory profile) internal returns (DeployHarness h) {
        vm.chainId(chainId);
        h = new DeployHarness();
        h.setRuntimeProfile(profile);
    }

    function _u3Reg(DeployHarness h) internal returns (UARegistry) {
        return UARegistry(h.deployRegistry(ChainUid.derive(G_U3, block.chainid)));
    }

    function _wrapperOf(DeployHarness h, uint256 j) internal returns (address w) {
        (w,) = h.pqWrapper(j, _ownPc(j), h.pqPrecompileCap(j));
    }

    /// Kind `j`'s wrapper on its own precompile at the harness's cap, created as the chain step does (the CREATE2 deployer,
    /// `DEPLOY_SALT`), its probe answered by a mocked precompile (forge's EVM has none).
    function _wrap(DeployHarness h, uint256 j) internal returns (address w) {
        address c = _ownPc(j);
        bytes memory init;
        (w, init) = h.pqWrapper(j, c, h.pqPrecompileCap(j));
        if (w.code.length != 0) return w;
        (bytes memory valid, bytes memory invalid) = h.pqProbeRows(j);
        vm.mockCall(c, valid, abi.encode(uint256(1)));
        vm.mockCall(c, invalid, abi.encode(uint256(0)));
        (bool ok,) = U3_DEPLOYER.call(bytes.concat(U3_SALT, init));
        vm.clearMockedCalls();
        require(ok && w.code.length != 0, "the wrapper's CREATE2");
        assertEq(IPqPrecompile(w).PRECOMPILE(), c, "the wrapper's candidate");
    }

    function _wrapAll(DeployHarness h) internal {
        for (uint256 j; j < 5; ++j) {
            _wrap(h, j);
        }
    }

    /// Kind `j` of `r`: on its wrapper (`pre`: the computed address, `PRECOMPILE()` the own address, the precompile cap) or on
    /// the Solidity verifier (`PRECOMPILE()` 0, the cached / Solidity cap).
    function _path(UARegistry r, DeployHarness h, uint256 j, bool pre) internal {
        address v = r.verifierOf(PQK[j]);
        assertTrue(v != address(0), string.concat(PQN[j], ": enabled"));
        if (pre) {
            assertEq(v, _wrapperOf(h, j), string.concat(PQN[j], ": the computed wrapper"));
            assertEq(IPqPrecompile(v).PRECOMPILE(), _ownPc(j), string.concat(PQN[j], ": its candidate"));
            assertEq(r.verifyCap(PQK[j]), h.pqPrecompileCap(j), string.concat(PQN[j], ": the precompile cap"));
        } else {
            assertEq(IPqPrecompile(v).PRECOMPILE(), address(0), string.concat(PQN[j], ": the Solidity verifier"));
            uint64[5] memory sol = [uint64(4_250_000), 5_950_000, 8_850_000, 2_500_000, 5_250_000];
            assertEq(r.verifyCap(PQK[j]), sol[j], string.concat(PQN[j], ": the Solidity cap"));
        }
    }

    /// No call to the own addresses of `mask` during what follows (`vm.expectCall` count 0).
    function _noCall(uint256 mask) internal {
        for (uint256 j; j < 5; ++j) {
            if ((mask >> j) & 1 != 0) vm.expectCall(_ownPc(j), bytes(""), 0);
        }
    }

    function _missingWrapper(uint256 j, address w) internal view returns (bytes memory) {
        return bytes(
            string.concat(
                "PQ_WRAPPER_MISSING ",
                vm.toString(abi.encodePacked(PQK[j])),
                ": no code at ",
                vm.toString(w),
                ", the CREATE2 of its wrapper (deploy.sh evm's chain step; fndsa-precompile FP-9)"
            )
        );
    }

    /// FP-9: a candidate listed and active with its wrapper present: each of the five kinds on that wrapper.
    function test_wrapper_present_is_precompile() public {
        DeployHarness h = _u3Harness(31337, _u3Profile(31337, true, _listOwn(31, 0)));
        _wrapAll(h);
        UARegistry r = _u3Reg(h);
        for (uint256 j; j < 5; ++j) {
            _path(r, h, j, true);
        }
    }

    /// FP-9: listed and active without code at the computed address: refused by name, no registry, never Solidity. Each kind
    /// in turn, in the registry's kind order, the earlier kinds' wrappers present; all five present: the control.
    function test_wrapper_missing_refused() public {
        DeployHarness h = _u3Harness(31337, _u3Profile(31337, true, _listOwn(31, 0)));
        uint256[5] memory order = [uint256(0), 1, 3, 4, 2];
        bytes32 u = ChainUid.derive(G_U3, block.chainid);
        for (uint256 n; n < 5; ++n) {
            uint256 j = order[n];
            vm.expectRevert(_missingWrapper(j, _wrapperOf(h, j)));
            h.deployRegistry(u);
            _wrap(h, j);
        }
        _path(_u3Reg(h), h, 0, true);
    }

    /// FP-9: the fork block before the listed activation: the Solidity verifier, no precompile address called, the wrappers
    /// present; at the activation: the wrappers.
    function test_before_activation_is_solidity() public {
        uint256 act = block.timestamp + 1000;
        DeployHarness h = _u3Harness(31337, _u3Profile(31337, true, _listOwn(31, act)));
        _wrapAll(h);
        _noCall(31);
        UARegistry r = _u3Reg(h);
        for (uint256 j; j < 5; ++j) {
            _path(r, h, j, false);
        }
        vm.warp(act);
        h = _u3Harness(31337, _u3Profile(31337, true, _listOwn(31, act)));
        r = _u3Reg(h);
        for (uint256 j; j < 5; ++j) {
            _path(r, h, j, true);
        }
    }

    /// FP-9 (e): `MLDSA_PRECOMPILE` decides the three ML-DSA kinds and `FNDSA_PRECOMPILE` the two Falcon kinds: each `off` in
    /// turn, every wrapper present: its kinds on Solidity with no call, the other flag's kinds unchanged.
    function test_one_flag_off_is_solidity_for_its_kinds() public {
        string memory p = _u3Profile(31337, true, _listOwn(31, 0));
        DeployHarness h = _u3Harness(31337, p);
        _wrapAll(h);
        h.setFlags(false, true);
        _noCall(7);
        UARegistry r = _u3Reg(h);
        for (uint256 j; j < 5; ++j) {
            _path(r, h, j, j >= 3);
        }
        h = _u3Harness(31337, p);
        h.setFlags(true, false);
        _noCall(24);
        r = _u3Reg(h);
        for (uint256 j; j < 5; ++j) {
            _path(r, h, j, j < 3);
        }
    }

    /// FP-9: a profile that lists no precompile, or does not keep its own: Solidity for every kind whatever answers there (the
    /// wrappers present), no call.
    function test_profile_lists_none_or_keeps_none_is_solidity() public {
        DeployHarness h = _u3Harness(31337, _u3Profile(31337, false, _listOwn(31, 0)));
        _wrapAll(h);
        _noCall(31);
        UARegistry r = _u3Reg(h);
        for (uint256 j; j < 5; ++j) {
            _path(r, h, j, false);
        }
        h = _u3Harness(31337, _u3Profile(31337, true, "")); // `_noCall` above holds for the whole test
        r = _u3Reg(h);
        for (uint256 j; j < 5; ++j) {
            _path(r, h, j, false);
        }
    }

    /// CTR-UA-0069, FP-16: a profile that lists the ML-DSA levels at EIP-8355's Draft `0x12` / `0x13` / `0x14`, a stand-in
    /// answering 1 at each: never a candidate, never called; the Solidity verifier.
    function test_draft_address_answering_is_solidity() public {
        string memory l = string.concat(
            _listing(0, address(0x12), 0), ",", _listing(1, address(0x13), 0), ",", _listing(2, address(0x14), 0)
        );
        DeployHarness h = _u3Harness(31337, _u3Profile(31337, true, l));
        for (uint256 i; i < 3; ++i) {
            address d = address(uint160(0x12 + i));
            vm.mockCall(d, bytes(""), abi.encode(uint256(1)));
            vm.expectCall(d, bytes(""), 0);
        }
        UARegistry r = _u3Reg(h);
        vm.clearMockedCalls();
        for (uint256 j; j < 3; ++j) {
            _path(r, h, j, false);
        }
    }

    /// FP-9: the deploy JSON's path per kind (`precompile <address>`, `cache`, `solidity`) and both flags.
    function test_book_path_per_kind() public {
        DeployHarness h = _u3Harness(31337, _u3Profile(31337, true, _listOwn(13, 0))); // mldsa44, mldsa87, fndsa512
        _wrap(h, 0);
        _wrap(h, 2);
        _wrap(h, 3);
        (, string memory json) = h.deployOnGenesis(G_U3, false, ska);
        UARegistry r = UARegistry(vm.parseJsonAddress(json, ".ua_registry"));
        string[5] memory want = [
            string.concat("precompile ", vm.toString(_ownPc(0))),
            "cache",
            string.concat("precompile ", vm.toString(_ownPc(2))),
            string.concat("precompile ", vm.toString(_ownPc(3))),
            "solidity"
        ];
        for (uint256 j; j < 5; ++j) {
            assertEq(vm.parseJsonString(json, string.concat(".", PQN[j], "_path")), want[j], PQN[j]);
            assertEq(vm.parseJsonAddress(json, string.concat(".", PQN[j], "_verifier")), r.verifierOf(PQK[j]), PQN[j]);
        }
        assertEq(vm.parseJsonString(json, ".mldsa_precompile"), "on");
        assertEq(vm.parseJsonString(json, ".fndsa_precompile"), "on");
    }

    /// FP-9: a profile listing one Falcon activation: one precompile-backed and one Solidity Falcon verifier (both wrappers
    /// present; the unlisted one never called).
    function test_one_key_schedule_one_of_each() public {
        DeployHarness h = _u3Harness(31337, _u3Profile(31337, true, _listOwn(8, 0)));
        _wrap(h, 3);
        _wrap(h, 4);
        _noCall(16);
        UARegistry r = _u3Reg(h);
        _path(r, h, 3, true);
        _path(r, h, 4, false);
    }

    /// FP-6 (c), FP-9: the cap is in the wrapper's address: a lowered cap is another address, and with only the larger cap's
    /// wrapper present a registry at the lowered cap is refused; the control at the larger cap takes it.
    function test_lowered_cap_other_address() public {
        DeployHarness h = _u3Harness(31337, _u3Profile(31337, true, _listOwn(8, 0)));
        (address big,) = h.pqWrapper(3, _ownPc(3), 2_500_000);
        (address low,) = h.pqWrapper(3, _ownPc(3), 2_000_000);
        assertTrue(big != low, "another address");
        assertEq(_wrap(h, 3), big);
        DeployHarness hl = _u3Harness(31337, _u3Profile(31337, true, _listOwn(8, 0)));
        hl.setPqCap(3, 2_000_000);
        vm.expectRevert(_missingWrapper(3, low));
        _u3Reg(hl);
        _path(_u3Reg(h), h, 3, true);
    }

    /// FP-9: each flag `on|off`; another value refused by name.
    function test_flag_value_refused() public {
        DeployHarness h = new DeployHarness();
        string[2] memory names = ["MLDSA_PRECOMPILE", "FNDSA_PRECOMPILE"];
        for (uint256 i; i < 2; ++i) {
            assertTrue(h.onOff(names[i], "on"));
            assertFalse(h.onOff(names[i], "off"));
            string[3] memory bad = ["maybe", "ON", ""];
            for (uint256 b; b < 3; ++b) {
                vm.expectRevert(bytes(string.concat(names[i], ": on or off")));
                h.onOff(names[i], bad[b]);
            }
        }
    }

    /// The SCaaS testnet profile's listings against `scaas-testnet/genesis.json`'s schedules: per kind, listed iff a schedule
    /// carries its gas key, the address its own one, the activation the first such schedule's timestamp; "" when they agree.
    function _specMismatch(string memory tbl, string memory p, string memory gen)
        internal
        view
        returns (string memory bad)
    {
        if (!vm.parseJsonBool(tbl, string.concat(p, ".keepsOwnPrecompiles"))) bad = " keepsOwnPrecompiles";
        for (uint256 j; j < 5; ++j) {
            bool found;
            uint256 ts;
            for (uint256 s;; ++s) {
                string memory sp = string.concat(".engine.Pqz.schedules[", vm.toString(s), "]");
                if (!vm.keyExistsJson(gen, sp)) break;
                if (vm.keyExistsJson(gen, string.concat(sp, ".", PQN[j], "Gas"))) {
                    (found, ts) = (true, vm.parseJsonUint(gen, string.concat(sp, ".timestamp")));
                    break;
                }
            }
            string memory lp = string.concat(p, ".ownPrecompiles.", PQN[j]);
            bool listed = vm.keyExistsJson(tbl, lp);
            if (listed != found) {
                bad = string.concat(bad, " ", PQN[j], listed ? " listed, absent from the chain spec" : " not listed");
            } else if (
                listed
                    && (vm.parseJsonUint(tbl, string.concat(lp, ".activation")) != ts
                        || vm.parseJsonAddress(tbl, string.concat(lp, ".address")) != _ownPc(j))
            ) {
                bad = string.concat(bad, " ", PQN[j], " activation or address");
            }
        }
    }

    /// FP-9: the SCaaS testnet profile (`chain-uids.json`) against its chain spec; controls: one timestamp changed, a gas key
    /// renamed in the chain spec (listed, absent), a kind renamed in the table (present, not listed).
    function test_profile_matches_testnet_chainspec() public {
        string memory tbl = vm.readFile("chain-uids.json");
        string memory p;
        for (uint256 i;; ++i) {
            p = string.concat(".chains[", vm.toString(i), "]");
            if (keccak256(bytes(vm.parseJsonString(tbl, string.concat(p, ".key")))) == keccak256("scaas-testnet")) {
                break;
            }
        }
        string memory gen = vm.readFile("../../pqz-core/nethermind/chain/scaas-testnet/genesis.json");
        assertEq(_specMismatch(tbl, p, gen), "", "the SCaaS testnet profile");
        assertEq(
            _specMismatch(tbl, p, vm.replace(gen, '"0x6b1e8d70"', '"0x6b1e8d71"')),
            " fndsa512 activation or address fndsa1024 activation or address",
            "control: a timestamp"
        );
        assertEq(
            _specMismatch(tbl, p, vm.replace(gen, '"mldsa87Gas"', '"mldsa88Gas"')),
            " mldsa87 listed, absent from the chain spec",
            "control: a key"
        );
        assertEq(
            _specMismatch(vm.replace(tbl, '"fndsa512"', '"fndsa513"'), p, gen),
            " fndsa512 not listed",
            "control: a kind"
        );
    }

    /// FP-9 "Test profiles" (re-review R-4): a chain id outside `_isTestChain`'s list that `chain-uids.json` does not list, a
    /// run-time profile keyed to it listing the five addresses as active, a stand-in answering at each: every kind on its
    /// Solidity verifier, no listed address called. The control is `test_wrapper_present_is_precompile` on the test chain.
    function test_production_chain_profile_is_solidity() public {
        uint256 c = 4_242_424_242;
        DeployHarness h = _u3Harness(c, _u3Profile(c, true, _listOwn(31, 0)));
        assertFalse(h.isTestChain(c));
        for (uint256 j; j < 5; ++j) {
            vm.mockCall(_ownPc(j), bytes(""), abi.encode(uint256(1)));
        }
        _noCall(31);
        UARegistry r = _u3Reg(h);
        vm.clearMockedCalls();
        for (uint256 j; j < 5; ++j) {
            _path(r, h, j, false);
        }
    }

    // ----- pq-kind-path Task 12: DeployBase under a profile that declares pqPaths (KP-2, KP-3, KP-4, KP-6, KP-7, KP-8, KP-21)

    /// A declared address that is not `mldsa65`'s own `0x…5caa0013` (KP-6).
    address internal constant DECL = address(0x0B0b65);

    /// The declaration with `mldsa65` on `precompile` at `a` and the four others on their software path.
    function _decl65(address a) internal pure returns (string memory) {
        return string.concat(
            '{"mldsa44":{"path":"cache"},"mldsa65":{"path":"precompile","address":"',
            vm.toString(a),
            '","source":"pq-kind-path test"},"mldsa87":{"path":"cache"},"fndsa512":{"path":"solidity"},',
            '"fndsa1024":{"path":"solidity"}}'
        );
    }

    /// A run-time test profile keyed to `chainId` and `genesis` with `pqPaths` `decl` and the fields `extra` (",…" or "").
    function _kpProfile(uint256 chainId, bytes32 genesis, string memory decl, string memory extra)
        internal
        pure
        returns (string memory)
    {
        return string.concat(
            '{"chainId":',
            vm.toString(chainId),
            ',"genesisHash":"',
            vm.toString(genesis),
            '","pqPaths":',
            decl,
            extra,
            "}"
        );
    }

    /// Kind `j`'s wrapper on the declared address `a` at the harness's precompile cap, created as the chain step does, its
    /// probe answered by the stand-in etched at `a` (`_ownStandInAt` for ML-DSA).
    function _declWrap(DeployHarness h, uint256 j, address a) internal returns (address w) {
        bytes memory init;
        (w, init) = h.pqWrapper(j, a, h.pqPrecompileCap(j));
        (bool ok,) = U3_DEPLOYER.call(bytes.concat(U3_SALT, init));
        require(ok && w.code.length != 0, "the declared wrapper's CREATE2");
        assertEq(IPqPrecompile(w).PRECOMPILE(), a, "bound to the declared address");
    }

    /// `deployRegistry` on `h` (chain of `G_U3`): whether it succeeded, the revert data, the harness's creations.
    function _kpReg(DeployHarness h) internal returns (bool ok, bytes memory ret, uint256 creates) {
        vm.startStateDiffRecording();
        (ok, ret) =
            address(h).call(abi.encodeCall(DeployHarness.deployRegistry, (ChainUid.derive(G_U3, block.chainid))));
        creates = _creates(vm.stopAndReturnStateDiff(), address(h));
    }

    function _kpRefused(bool ok, bytes memory ret, uint256 creates, string memory name, string memory what)
        internal
        pure
    {
        assertFalse(ok, what);
        assertTrue(vm.contains(string(ret), name), string.concat(what, ": ", string(ret)));
        assertEq(creates, 0, string.concat(what, ": no registry transaction"));
    }

    /// KP-2 in forge: from a valid declaring run-time profile (the positive control: it deploys), one change each, every
    /// case of deploybook.py's check but the repeated key (forge's JSON reader cannot see one; the Python readers' case):
    /// each `CHAIN_ROW_PQ_PATHS` with no registry transaction. A Draft-number address passes the check (§10 item 3).
    function test_kp2_profile_refusals_in_forge() public {
        vm.pauseGasMetering(); // fifteen harnesses: past the test's gas limit, metered
        string memory ok = _decl65(DECL);
        string memory a = vm.toString(DECL);
        string[2][14] memory bad = [
            ["not an object", "[1]"],
            ["beside keepsOwnPrecompiles", ""],
            ["beside ownPrecompiles", ""],
            ["unknown key", vm.replace(ok, '"fndsa1024":', '"mldsa99":{"path":"cache"},"fndsa1024":')],
            ["kind missing", vm.replace(ok, ',"fndsa1024":{"path":"solidity"}', "")],
            ["kind not an object", vm.replace(ok, '"fndsa512":{"path":"solidity"}', '"fndsa512":"solidity"')],
            ["another path", vm.replace(ok, '"mldsa44":{"path":"cache"}', '"mldsa44":{"path":"solidity"}')],
            ["a path in other case", vm.replace(ok, '"mldsa44":{"path":"cache"}', '"mldsa44":{"path":"Cache"}')],
            [
                "software with an address",
                vm.replace(
                    ok, '"mldsa44":{"path":"cache"}', string.concat('"mldsa44":{"path":"cache","address":"', a, '"}')
                )
            ],
            ["precompile without an address", vm.replace(ok, string.concat('"address":"', a, '",'), "")],
            ["zero address", vm.replace(ok, a, vm.toString(address(0)))],
            ["short address", vm.replace(ok, a, "0x0b0b65")],
            ["precompile without its source", vm.replace(ok, ',"source":"pq-kind-path test"', "")],
            [
                "two kinds at one address",
                vm.replace(
                    ok,
                    '"fndsa512":{"path":"solidity"}',
                    string.concat('"fndsa512":{"path":"precompile","address":"', vm.toLowercase(a), '","source":"s"}')
                )
            ]
        ];
        // each case's own refusal, so a refusal removed is not hidden behind a later one
        string[14] memory reason = [
            "pqPaths is not an object",
            "pqPaths beside keepsOwnPrecompiles or ownPrecompiles",
            "pqPaths beside keepsOwnPrecompiles or ownPrecompiles",
            "mldsa99 is no kind",
            "fndsa1024 missing",
            "fndsa512 is not an object",
            "mldsa44.path solidity is not precompile or cache",
            "mldsa44.path Cache is not precompile or cache",
            "mldsa44: the software path cache with an address",
            "mldsa65: precompile without a 20-byte non-zero address",
            "mldsa65: precompile without a 20-byte non-zero address",
            "mldsa65: precompile without a 20-byte non-zero address",
            "mldsa65: precompile without its source",
            "mldsa65 and fndsa512 at one address"
        ];
        string[14] memory extra;
        (extra[1], extra[2]) = (',"keepsOwnPrecompiles":true', ',"ownPrecompiles":{}');
        bad[1][1] = ok;
        bad[2][1] = ok;
        string memory soft = vm.replace(
            ok,
            string.concat('{"path":"precompile","address":"', a, '","source":"pq-kind-path test"}'),
            '{"path":"cache"}'
        );
        (bool done,, uint256 acc) = _regWithProfile(31337, G_COPY, _kpProfile(31337, G_COPY, soft, ""));
        assertTrue(done && acc > 0, "positive control: every kind on software deploys");
        for (uint256 i; i < bad.length; ++i) {
            (bool r, bytes memory ret, uint256 c) =
                _regWithProfile(31337, G_COPY, _kpProfile(31337, G_COPY, bad[i][1], extra[i]));
            _kpRefused(r, ret, c, "CHAIN_ROW_PQ_PATHS", bad[i][0]);
            assertTrue(vm.contains(string(ret), reason[i]), string.concat(bad[i][0], ": ", string(ret)));
        }
        DeployHarness h = new DeployHarness();
        h.setRuntimeProfile(_kpProfile(31337, G_COPY, vm.replace(ok, a, vm.toString(address(0x13))), ""));
        (bool decl, bool[5] memory pre, address[5] memory at) = h.pqPaths(ChainUid.derive(G_COPY, 31337));
        assertTrue(decl && pre[1] && at[1] == address(0x13), "a Draft number passes the check");
    }

    /// Review D-4 (KP-2): `DeployBase` refuses a run-time profile whose `genesisHash` is not 32 bytes of 0x-hex,
    /// `PQ_PROFILE_GENESIS`, as `deploy.sh` and the chain step do, with no registry transaction (such a profile matched
    /// no chain and was dropped silently, the flags deciding: a bare forge run). Positive control: the 32-byte one
    /// deploys.
    function test_kp2_profile_genesis_in_forge() public {
        vm.pauseGasMetering();
        string memory soft = vm.replace(
            _decl65(DECL),
            string.concat('{"path":"precompile","address":"', vm.toString(DECL), '","source":"pq-kind-path test"}'),
            '{"path":"cache"}'
        );
        string memory ok = _kpProfile(31337, G_COPY, soft, "");
        (bool done,, uint256 acc) = _regWithProfile(31337, G_COPY, ok);
        assertTrue(done && acc > 0, "positive control: the 32-byte genesisHash deploys");
        // review R1-D-11: a 66-character value that is not hex, and no genesisHash at all, are refused alike
        string[3] memory bad = ["", "0x1234", "0xzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"];
        for (uint256 i; i <= bad.length; ++i) {
            string memory prof = vm.replace(
                ok,
                string.concat('"genesisHash":"', vm.toString(G_COPY), '"'),
                i < bad.length ? string.concat('"genesisHash":"', bad[i], '"') : '"noGenesisHash":""'
            );
            (bool r, bytes memory ret, uint256 c) = _regWithProfile(31337, G_COPY, prof);
            _kpRefused(r, ret, c, "PQ_PROFILE_GENESIS", i < bad.length ? string.concat("genesisHash ", bad[i]) : "none");
        }
    }

    /// KP-3, KP-5, KP-6: `mldsa65` declared `precompile` at a non-`5caa` address (its stand-in answering "no code" through
    /// the harness's code read): its wrapper bound to the declared address at the precompile cap, the four others on
    /// software, no own or other address called; both flags `off` change nothing (neither flag is read).
    function test_kp_declared_one_wrapper() public {
        DeployHarness h = _u3Harness(31337, _kpProfile(31337, G_U3, _decl65(DECL), ""));
        _ownStandInAt(DECL, 1);
        address w = _declWrap(h, 1, DECL);
        h.setNoCode(DECL);
        h.setFlags(false, false);
        _noCall(31);
        vm.expectCall(DECL, bytes(""), 0);
        UARegistry r = _u3Reg(h);
        assertEq(r.verifierOf(PQK[1]), w, "mldsa65: the declared wrapper");
        assertEq(r.verifyCap(PQK[1]), h.pqPrecompileCap(1), "mldsa65: the precompile cap");
        for (uint256 j; j < 5; ++j) {
            if (j != 1) _path(r, h, j, false);
        }
    }

    /// KP-21 in forge: the same stand-in through the production code read: `PQ_PRECOMPILE_HAS_CODE mldsa65`, no registry
    /// transaction; the production read gives an etched address's code and an empty account's none.
    function test_kp21_declared_address_with_code_refused() public {
        DeployHarness h = _u3Harness(31337, _kpProfile(31337, G_U3, _decl65(DECL), ""));
        _ownStandInAt(DECL, 1);
        _declWrap(h, 1, DECL);
        (bool ok, bytes memory ret, uint256 c) = _kpReg(h);
        _kpRefused(ok, ret, c, "PQ_PRECOMPILE_HAS_CODE mldsa65", "code at the declared address");
        assertTrue(h.pqCodeAt(DECL), "the production read: an etched address has code");
        assertFalse(h.pqCodeAt(address(0x0B0b66)), "the production read: an empty account has none");
    }

    /// KP-4: the declared wrapper's code missing: `PQ_WRAPPER_MISSING`, never the software path.
    function test_kp4_declared_wrapper_missing() public {
        DeployHarness h = _u3Harness(31337, _kpProfile(31337, G_U3, _decl65(DECL), ""));
        h.setNoCode(DECL);
        (address w,) = h.pqWrapper(1, DECL, h.pqPrecompileCap(1));
        vm.expectRevert(_missingWrapper(1, w));
        _u3Reg(h);
    }

    /// KP-7: on a declaring profile each of `MLDSA_PRECOMPILE`, `FNDSA_PRECOMPILE` and `DEPLOY_SET` set is refused
    /// `PQ_FLAG_WITH_PATHS` naming it, no registry transaction; none set: deploys (the control).
    function test_kp7_flag_with_paths_refused() public {
        string[3] memory names = ["MLDSA_PRECOMPILE", "FNDSA_PRECOMPILE", "DEPLOY_SET"];
        for (uint256 i; i < 3; ++i) {
            DeployHarness h = _u3Harness(31337, _kpProfile(31337, G_U3, _decl65(DECL), ""));
            h.setNoCode(DECL);
            h.setPathFlags(names[i]);
            (bool ok, bytes memory ret, uint256 c) = _kpReg(h);
            _kpRefused(ok, ret, c, string.concat("PQ_FLAG_WITH_PATHS: ", names[i]), names[i]);
        }
    }

    /// The deploy JSON on `profile` (KP-3, KP-20; owner 2026-12-21, §10 item 2), on Hedera's 10.5 M budget: `pq_path_source`
    /// `profile`, both flag fields `profile`, each installed kind's path the declared one, and `mldsa87` declared `cache`
    /// not fitting: `not installed` with its cap and the budget.
    function test_kp_json_on_profile() public {
        DeployHarness h = _u3Harness(298, _kpProfile(298, G_U3, _decl65(DECL), ""));
        _ownStandInAt(DECL, 1);
        _declWrap(h, 1, DECL);
        h.setNoCode(DECL);
        (, string memory json) = h.deployOnGenesisHedera(G_U3, ska);
        assertEq(vm.parseJsonString(json, ".pq_path_source"), "profile");
        assertEq(vm.parseJsonString(json, ".mldsa_precompile"), "profile");
        assertEq(vm.parseJsonString(json, ".fndsa_precompile"), "profile");
        string[5] memory want =
            ["cache", string.concat("precompile ", vm.toString(DECL)), "not installed", "solidity", "solidity"];
        for (uint256 j; j < 5; ++j) {
            assertEq(vm.parseJsonString(json, string.concat(".", PQN[j], "_path")), want[j], PQN[j]);
        }
        assertEq(vm.parseJsonUint(json, ".mldsa87_cap"), 8_850_000);
        assertEq(vm.parseJsonUint(json, ".mldsa87_budget"), 10_500_000);
    }

    /// The deploy JSON on `flags` (no declaration): `pq_path_source` `flags`, the flag fields `on`, and the same
    /// `not installed` record (one rule for both kinds of row).
    function test_kp_json_on_flags() public {
        vm.chainId(298);
        DeployHarness h = new DeployHarness();
        (, string memory json) = h.deploy(UID, false, ska, true);
        assertEq(vm.parseJsonString(json, ".pq_path_source"), "flags");
        assertEq(vm.parseJsonString(json, ".mldsa_precompile"), "on");
        assertEq(vm.parseJsonString(json, ".fndsa_precompile"), "on");
        assertEq(vm.parseJsonString(json, ".mldsa87_path"), "not installed");
        assertEq(vm.parseJsonUint(json, ".mldsa87_cap"), 8_850_000);
        assertEq(vm.parseJsonUint(json, ".mldsa87_budget"), 10_500_000);
    }

    /// KP-8: the five wrapper addresses on the kinds' own addresses at the precompile caps (the SCaaS testnet row's
    /// listings) equal those of `46b842c52` (no `src/` input, probe row or salt moved).
    function test_kp8_own_wrapper_addresses_pinned() public {
        DeployHarness h = new DeployHarness();
        address[5] memory pinned = [
            address(0xE3c195d7a1f315b030a20660C3699cD241e6dd35),
            address(0x2519bD0923244C6A9758f9D025259403810B6D10),
            address(0x7A1d1c9C13A0362A4723dAeB2b98128755Fa5738),
            address(0xdA9c167BF30e0251300472a284E1145acAac75e0),
            address(0xcb9c644797A5b09f9fb689cE567CE9f5e14EaEee)
        ];
        for (uint256 j; j < 5; ++j) {
            (address w,) = h.pqWrapper(j, _ownPc(j), h.pqPrecompileCap(j));
            assertEq(w, pinned[j], PQN[j]);
        }
    }

    // ----- Task U4: the chain step (script/pq_verifiers.py) against DeployBase, through `vm.ffi` (forge test --ffi; without
    // it these two tests skip by name; CI's evm job runs them with --ffi beside the script tests)

    /// `script/pq_verifiers.py <args>` through `vm.ffi`; (output, false) when ffi is off.
    function _sender(string memory args) internal returns (bytes memory out, bool on) {
        string[] memory c = new string[](3);
        (c[0], c[1], c[2]) = ("sh", "-c", string.concat("python3 -I script/pq_verifiers.py ", args));
        try this.ffiRun(c) returns (bytes memory o) {
            return (o, true);
        } catch (bytes memory e) {
            if (vm.contains(string(e), "FFI is disabled")) {
                vm.skip(true, "the sender's comparison needs forge test --ffi");
                return ("", false);
            }
            assembly {
                revert(add(e, 32), mload(e))
            }
        }
    }

    function ffiRun(string[] calldata c) external returns (bytes memory) {
        return vm.ffi(c);
    }

    /// FP-9 "The chain step is a sender": its address function equals DeployBase's (`_pqWrapper`), per kind, at the
    /// installed precompile cap and at a lowered one (the cap is part of the address); a candidate that is not the kind's
    /// own address gives another address on both sides.
    function test_sender_address_equals_deploybase() public {
        DeployHarness h = new DeployHarness();
        for (uint256 j; j < 5; ++j) {
            uint64 cap = h.pqPrecompileCap(j);
            uint64[2] memory caps = [cap, cap - cap / 10];
            for (uint256 k; k < 2; ++k) {
                (address w,) = h.pqWrapper(j, _ownPc(j), caps[k]);
                (bytes memory out, bool on) = _sender(
                    string.concat("address ", vm.toString(j), " ", vm.toString(_ownPc(j)), " ", vm.toString(caps[k]))
                );
                if (!on) return;
                assertEq(
                    address(bytes20(out)), w, string.concat("kind ", vm.toString(j), " cap ", vm.toString(caps[k]))
                );
            }
        }
    }

    /// pq-kind-path KP-6 (review focus 2): the wrapper address from a declared address, read by `DeployBase._pqPaths` from
    /// a profile in mixed case and in lower case, equals the chain step's for the same spelling, per kind.
    function test_sender_declared_address_equals_deploybase() public {
        string memory mixed = "0x00000000000000000000000000000000000B0B6";
        for (uint256 s; s < 2; ++s) {
            string memory d = "{";
            string[5] memory spelled;
            for (uint256 j; j < 5; ++j) {
                spelled[j] = string.concat(mixed, vm.toString(j));
                if (s == 1) spelled[j] = vm.toLowercase(spelled[j]);
                d = string.concat(
                    d,
                    j == 0 ? "" : ",",
                    '"',
                    PQN[j],
                    '":{"path":"precompile","address":"',
                    spelled[j],
                    '","source":"s"}'
                );
            }
            DeployHarness h = _u3Harness(31337, _kpProfile(31337, G_U3, string.concat(d, "}"), ""));
            (bool decl,, address[5] memory at) = h.pqPaths(ChainUid.derive(G_U3, block.chainid));
            assertTrue(decl, "declared");
            for (uint256 j; j < 5; ++j) {
                assertEq(at[j], address(uint160(0xB0B60 + j)), spelled[j]);
                (address w,) = h.pqWrapper(j, at[j], h.pqPrecompileCap(j));
                (bytes memory out, bool on) = _sender(
                    string.concat("address ", vm.toString(j), " ", spelled[j], " ", vm.toString(h.pqPrecompileCap(j)))
                );
                if (!on) return;
                assertEq(address(bytes20(out)), w, spelled[j]);
            }
        }
    }

    /// KP-2: DeployBase's kind names and software path names equal deploybook.py's (`PQ_KINDS`, `PQ_SOFTWARE`), in order.
    function test_sender_kind_names_equal_deploybook() public {
        DeployHarness h = new DeployHarness();
        string memory want;
        for (uint256 j; j < 5; ++j) {
            (string memory n, string memory soft) = h.pqKindNames(j);
            want = string.concat(want, n, "=", soft, j < 4 ? "," : "");
        }
        string[] memory c = new string[](3);
        (c[0], c[1], c[2]) =
        (
            "sh",
            "-c",
            "python3 -I -c 'import sys; sys.path.insert(0, \"script\"); import deploybook as d; print(\",\".join(k + \"=\" + d.PQ_SOFTWARE[k] for k in d.PQ_KINDS), d.PQ_PRECOMPILE, end=\"\")'"
        );
        try this.ffiRun(c) returns (bytes memory o) {
            assertEq(string(o), string.concat(want, " precompile"));
        } catch (bytes memory e) {
            if (vm.contains(string(e), "FFI is disabled")) {
                vm.skip(true, "the comparison needs forge test --ffi");
                return;
            }
            assembly {
                revert(add(e, 32), mload(e))
            }
        }
    }

    /// pq-kind-path KP-23 (plan Task 3): the live fork gate's EIP-2537 check sends `UAPrecompileProbe`'s creation code
    /// as `DeployBase._precompiles` does, read from this build's out directory (script/fork_live_gate.py probe-code).
    function test_sender_gate_probe_equals_deploybase() public {
        string[] memory c = new string[](3);
        (c[0], c[1], c[2]) = ("sh", "-c", "python3 -I script/fork_live_gate.py probe-code");
        try this.ffiRun(c) returns (bytes memory o) {
            assertEq(keccak256(o), keccak256(type(UAPrecompileProbe).creationCode), "the gate's probe code");
        } catch (bytes memory e) {
            if (vm.contains(string(e), "FFI is disabled")) {
                vm.skip(true, "the gate's comparison needs forge test --ffi");
                return;
            }
            assembly {
                revert(add(e, 32), mload(e))
            }
        }
    }

    /// FP-9 "Test profiles" (R2-1): the sender's test-chain list equals `_isTestChain` over every listed id and each
    /// range's edges and their neighbours.
    function test_sender_test_chain_list_equals_deploybase() public {
        uint256[34] memory ids = [
            uint256(31337),
            1337,
            22778,
            22779,
            22780,
            22781,
            22782,
            11155111,
            560048,
            17000,
            63,
            97,
            10200,
            80002,
            84532,
            11142220,
            44787,
            11155420,
            421614,
            43113,
            59141,
            31899,
            31900,
            31901,
            31998,
            31999,
            32000,
            295,
            296,
            297,
            298,
            299,
            1,
            4_242_424_242
        ];
        DeployHarness h = new DeployHarness();
        string memory args = "is-test-chain";
        string memory want;
        for (uint256 i; i < ids.length; ++i) {
            args = string.concat(args, " ", vm.toString(ids[i]));
            want = string.concat(want, h.isTestChain(ids[i]) ? "y" : "n");
        }
        (bytes memory out, bool on) = _sender(args);
        if (!on) return;
        assertEq(string(out), want);
    }
}
