// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {sizeBaselineRow} from "./SizeBaseline.sol";
import {console} from "forge-std/Script.sol";
import {DeployBook} from "./DeployBook.sol";
import {ChainUid} from "../src/common/ChainUid.sol";
import {Vm, VmSafe} from "forge-std/Vm.sol";
import {OpenFactory} from "../src/factory/OpenFactory.sol";
import {OpenFactoryLib} from "../src/factory/OpenFactoryLib.sol";
import {IOpenFactory} from "../src/factory/IOpenFactory.sol";
import {IFactoryToken, ENV_ZETHER_TAX, ENV_ZETHER_POOL_TAX} from "../src/factory/IFactoryToken.sol";
import {ChainEnvCode} from "../src/factory/ChainEnvCode.sol";
import {MetaTxLib} from "../src/common/MetaTxLib.sol";
import {GovernanceLib} from "../src/governance/GovernanceLib.sol";
import {RoleHolderLevelLib} from "../src/governance/RoleHolderLevelLib.sol";
import {GovernanceBits} from "../src/governance/GovernanceBits.sol";
import {GovernanceRouter} from "../src/governance/GovernanceRouter.sol";
import {TokenStore} from "../src/metatx/TokenStore.sol";
import {WrappedLib} from "../src/metatx/WrappedLib.sol";
import {MtxPipelineLib} from "../src/metatx/MtxPipelineLib.sol";
import {HederaLib} from "../src/hedera/HederaLib.sol";
import {TradeLib} from "../src/trade/TradeLib.sol";
import {ZetherLib} from "../src/zether/ZetherLib.sol";
import {ZetherWrappedLib} from "../src/zether/ZetherWrappedLib.sol";
import {FaceLedgerLib} from "../src/metatx/FaceLedgerLib.sol";
import {ZetherAuditorLib} from "../src/zether/ZetherAuditorLib.sol";
import {ZetherSecondAuditorLib} from "../src/zether/ZetherSecondAuditorLib.sol";
import {ZetherSecondAuditorVerifier} from "../src/zether/ZetherSecondAuditorVerifier.sol";
import {ZetherPoolSecondAuditorLib} from "../src/zether/pool/ZetherPoolSecondAuditorLib.sol";
import {ZetherPoolSecondAuditorVerifier} from "../src/zether/pool/ZetherPoolSecondAuditorVerifier.sol";
import {ZetherSecondAuditorTaxLib} from "../src/zether/ZetherSecondAuditorTaxLib.sol";
import {ZetherPoolSecondAuditorTaxLib} from "../src/zether/pool/ZetherPoolSecondAuditorTaxLib.sol";
import {ZetherPoolSecondAuditorTaxVerifier} from "../src/zether/pool/ZetherPoolSecondAuditorTaxVerifier.sol";
import {ZetherTaxLib} from "../src/zether/ZetherTaxLib.sol";
import {ConfTaxLib} from "../src/regulated/ConfTaxLib.sol";
import {ZetherTaxInnerProductVerifierBls12381} from "../src/zether/ZetherTaxInnerProduct.sol";
import {ZetherTaxVerifierBls12381, IZetherTaxVerifier} from "../src/zether/ZetherTaxVerifier.sol";
import {ZetherPoolLib} from "../src/zether/pool/ZetherPoolLib.sol";
import {ZetherPoolSpendLib} from "../src/zether/pool/ZetherPoolSpendLib.sol";
import {PoseidonBls} from "../src/zether/pool/PoseidonBls.sol";
import {ZetherPoolVerifier} from "../src/zether/pool/ZetherPoolVerifier.sol";
import {ZetherPoolTaxLib} from "../src/zether/pool/ZetherPoolTaxLib.sol";
import {ZetherPoolTaxVerifier} from "../src/zether/pool/ZetherPoolTaxVerifier.sol";
import {IZetherPoolVerifier} from "../src/zether/pool/IZetherPoolVerifier.sol";
import {IZetherPool} from "../src/zether/pool/IZetherPool.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {NormalToken} from "../src/metatx/NormalToken.sol";
import {WrappedToken} from "../src/metatx/WrappedToken.sol";
import {NormalRegulatedToken} from "../src/regulated/NormalRegulatedToken.sol";
import {WrappedRegulatedToken} from "../src/regulated/WrappedRegulatedToken.sol";
import {NormalZetherRegulatedToken} from "../src/regulated/NormalZetherRegulatedToken.sol";
import {RegulatedLib} from "../src/regulated/RegulatedLib.sol";
import {ComplianceRegistry} from "../src/regulated/ComplianceRegistry.sol";
import {SCaaSDex} from "../src/dex/SCaaSDex.sol";
import {PqChat} from "../src/pqchat/PqChat.sol";
import {PqChatLib} from "../src/pqchat/PqChatLib.sol";
import {IPqChat} from "../src/pqchat/IPqChat.sol";
import {PqVault} from "../src/pqvault/PqVault.sol";
import {IPqVault} from "../src/pqvault/IPqVault.sol";
import {UARegistry} from "../src/ua/UARegistry.sol";
import {IUARegistry} from "../src/ua/IUARegistry.sol";
import {UARegistryCoreLib} from "../src/ua/UARegistryCoreLib.sol";
import {UARegistryAuxLib} from "../src/ua/UARegistryAuxLib.sol";
import {UARegistryRegLib} from "../src/ua/UARegistryRegLib.sol";
import {UARegistryPayLib} from "../src/ua/UARegistryPayLib.sol";
import {RelayFeeRouter, RelayFeeExecutor} from "../src/metatx/RelayFeeRouter.sol";
import {UAKinds} from "../src/ua/UAKinds.sol";
import {PqUA} from "../src/ua/PqUA.sol";
import {WebAuthnP256Verifier} from "../src/ua/verifiers/WebAuthnP256Verifier.sol";
import {P256Verifier} from "../src/ua/verifiers/P256Verifier.sol";
import {Ed25519Verifier} from "../src/ua/verifiers/Ed25519Verifier.sol";
import {Bip340Verifier} from "../src/ua/verifiers/Bip340Verifier.sol";
import {Secp256k1Verifier} from "../src/ua/verifiers/Secp256k1Verifier.sol";
import {
    SchnorrBn254Verifier,
    SchnorrBls12381Verifier,
    BlsMinSigBls12381Verifier,
    BlsMinSigBn254Verifier,
    ZetherSchnorrBls12381Verifier
} from "../src/ua/verifiers/PairingVerifiers.sol";
import {Musig2Secp256k1Verifier} from "../src/ua/verifiers/Musig2Secp256k1Verifier.sol";
import {BlsMultiBls12381Verifier} from "../src/ua/verifiers/BlsMultiBls12381Verifier.sol";
import {FrostSecp256k1Verifier} from "../src/ua/verifiers/FrostSecp256k1Verifier.sol";
import {Musig2Bn254Verifier} from "../src/ua/verifiers/Musig2Bn254Verifier.sol";
import {FrostBn254Verifier} from "../src/ua/verifiers/FrostBn254Verifier.sol";
import {MldsaVerifier} from "../src/ua/MlDsa.sol";
import {FndsaVerifier} from "../src/ua/FnDsa.sol";
import {SlhdsaVerifier} from "../src/ua/SlhDsa.sol";
import {UAPrecompileProbe} from "./UAPrecompileProbe.sol";
import {kindModuleNames, kindImplArgs, secondAuditorBothMaxPayees} from "./KindModules.sol";
import {pqzLibs, withRegulatedLib, withConfTaxLib} from "./PqzClosure.sol";
import {ImplArgs} from "../src/metatx/ITokenModule.sol";
import {ZetherDisclosure} from "../src/zether/ZetherDisclosure.sol";
import {ZetherStatements} from "../src/zether/ZetherStatements.sol";
import {SmartKeyAccountFactory} from "../src/account/SmartKeyAccountFactory.sol";
import {
    ZetherInnerProductVerifierBls12381,
    ZetherTransferVerifierBls12381,
    ZetherBurnVerifierBls12381
} from "../src/zether/ZetherVerifier.sol";
import {IZetherInnerProductVerifier} from "../src/zether/IZetherVerifier.sol";
import {NormalZetherToken} from "../src/zether/NormalZetherToken.sol";
import {WrappedZetherToken} from "../src/zether/WrappedZetherToken.sol";
import {IPqzSecondAuditor} from "../src/pqz/IPqzSecondAuditor.sol";
import {PqzKeyVerifier} from "../src/pqz/PqzKeyVerifier.sol";
import {PqzSafety} from "../src/pqz/PqzSafety.sol";
import {PqzSet} from "../src/pqz/PqzSet.sol";
import {PublishGuard} from "./pqz/PublishGuard.sol";
import {PqzChainWords} from "./pqz/PqzChainWords.sol";
import {PqPrecompileProbe} from "./PqPrecompileProbe.sol";
import {DeployGas} from "./DeployGas.sol";

/// @notice The public-chain gate's probe (Q4): one CREATE2 of `code`, so a release that is not a call (the UA registry, its
///         library) is measured as its own transaction. Deployed only inside the gate's snapshot, never sent.
contract ReleaseProbe {
    function deploy(bytes calldata code) external returns (address a) {
        bytes memory c = code;
        assembly ("memory-safe") { a := create2(0, add(c, 32), mload(c), 0) }
        require(a != address(0), "ReleaseProbe: the creation reverted");
    }
}

/// @title Shared deploy steps (CTR-GEN-0005, CTR-GEN-0006, NET-EVM-0005): `chain_uid` from the RPC, the deterministic CREATE2
///        deployer, the UA registry with its verifiers, the token factory with its implementations, the `chainUid()` gate.
/// @notice `new X{salt: DEPLOY_SALT}(…)` inside a broadcast goes through the deterministic deployer at `CREATE2_FACTORY`
///         (forge-std), so an address depends only on the init code and the salt: a contract that takes `chain_uid`
///         gets a different address on each chain, the others the same one. Re-running on the same chain collides:
///         a new version needs a new `DEPLOY_SALT`.
abstract contract DeployBase is DeployBook, PqzChainWords {
    /// @notice CREATE2 salt of every contract: `DEPLOY_SALT` env, default `keccak256("scaas.deploy.v1")`.
    bytes32 internal salt;
    /// @notice The chain's `chain_uid`, derived from the RPC's block 0 hash and chain id (`DeployBook._chainUid`).
    bytes32 internal uid;
    /// @notice `DEPLOY_ZETHER` env (default false): also deploy the Zether stack (`_deployZether`, any chain
    ///         but Hedera; owner ruling 2026-10-31).
    bool internal deployZether;
    /// @notice `DEPLOY_WRAPPED` env (default false): also deploy the `WRAPPED` release (`_deployWrapped`, GD-12; CTR-GOV-0019:
    ///         every kind runs on the SCaaS testnet).
    bool internal deployWrapped;
    /// @notice `DEPLOY_REGULATED` env (default false): also deploy the regulated releases (`_deployRegulated`, regulated-kinds
    ///         spec §6.1): kinds 8 and 9, enabled (plan T28), and the canonical `ComplianceRegistry` (plan T33).
    bool internal deployRegulated;
    /// @notice `DEPLOY_PQCHAT` env (default false): also register `PqChat` (UA-7, D22: class 3, kind 0 on the generic path) and,
    ///         when the chain's notice period is 0, create one instance (`_deployPqChat`, plan 3c T92).
    bool internal deployPqChat;
    /// @notice `DEPLOY_PQVAULT` env (default false): also register `PqVault` (CTR-PQV-0002, CTR-PQV-0013: class 4, kind 0 on the generic
    ///         path, no body module) and, when the chain's notice period is 0, create one instance (`_deployPqVault`, PqVault
    ///         plan V7).
    bool internal deployPqVault;
    /// @notice `DEPLOY_PQZ` env (default false; on for the SCaaS testnet, owner 2026-11-15): also the PQZ releases 4, 5, 12, 13
    ///         on this factory (`_deployPqz`), their deps `PQZ_KEY_VERIFIER` (and the pool's sink pointer at a set with a pool).
    bool internal deployPqz;
    /// @notice `PQZ_KEY_VERIFIER` env (default 0): the `pqz-mlwe` 0x0142 verifier, whose constructor probes the chain's `PQZ`
    ///         precompile, so forge's EVM cannot build it; `deploy.sh evm`'s first step (`script/pq_verifiers.py`, e2e.py's
    ///         builders) deploys it by CREATE2 with `DEPLOY_SALT` on the real chain after its probe passed. The gen-1 registry
    ///         lists `pqz-mlwe` on it; a registry that misses it where the chain answers the `PQZ` self-test is refused by name
    ///         (`_pqPrecompiles`, `_checkGen1Kinds`). The five PQ verify kinds take nothing handed in (fndsa-precompile FP-9:
    ///         `_pqVerifier`).
    address internal pqzKeyVerifier;
    /// @notice `MLDSA_PRECOMPILE` (the three ML-DSA kinds, as built; owner 2026-11-15, CTR-UA-0023 / CTR-UA-0039) and
    ///         `FNDSA_PRECOMPILE` (the two Falcon kinds; owner 2026-12-08), each `on` (default) or `off`, read once
    ///         (`_pqFlags`; a runtime flag, no codegen). `off`: the kind's Solidity verifier (ML-DSA on the registry's
    ///         expanded-key cache) whatever the chain has; `on`: the chain profile decides (`_pqVerifier`, FP-9). The SCaaS
    ///         testnet's main registry deploys `on`; the matrix's `mldsaalt` group deploys the opposite `MLDSA_PRECOMPILE`.
    bool internal mldsaPrecompile;
    bool internal fndsaPrecompile;
    /// @notice `COMPLIANCE_ADMIN` env, a UA id (`bytes32`), required with `DEPLOY_REGULATED`, no default (round 3r, spec §6):
    ///         the canonical `ComplianceRegistry`'s first admin, native or derived (the router is its constructor argument;
    ///         CTR-AS-0007, regulated-kinds spec §6.1, F-21); the registry's constructor refuses 0 (`AdminZero`).
    bytes32 internal complianceAdmin;
    /// @notice `FACTORY_ADMIN_NEXT` env (optional `bytes32`, round 3r spec §6): the run's last transaction is the factory's
    ///         `transferAdmin(next, chainUid)`; `next` accepts by its own signed `mtxAcceptAdmin`, a separate step. JSON `factory_admin`,
    ///         `factory_pending_admin`.
    bytes32 internal factoryAdminNext;
    /// @notice The chain's `SmartKeyAccountFactory` (`Deploy.s.sol` sets it first), the directory's entry; 0 leaves it open.
    address internal accountFactory;
    /// @notice The relay pair's salt on every stack (spec §13.2, Fable P2-2): one address on every chain, reused when there;
    ///         `DEPLOY_SALT` moves only the rest.
    bytes32 internal constant RELAY_SALT = keccak256("scaas.deploy.v1");
    /// @notice The directory's entries this run deployed or reused (`_deployShared`), written by `_writeDirectory`.
    address internal relayFeeRouter;
    address internal relayFeeExecutor;
    address internal complianceRegistry;
    address internal zetherStatements;
    /// @notice `OpenFactory.noticePeriod` (plan 5g-Z2; owner ruling 2026-10-20): `NOTICE_PERIOD` env. Safe by default:
    ///         every chain not in `_isTestChain` is a mainnet (22777, Hedera 295, Ethereum, BSC, an unknown chain), with
    ///         default and floor 3 days; 22779 defaults to 10 minutes, the other test / dev chains to 0. At most 30 days
    ///         (`MAX_NOTICE_PERIOD`, the factory's).
    uint64 internal noticePeriod;
    /// @notice The chain's per-transaction gas cap (owner X1, spec 2026-11-19-registry-verify-only-kinds §9): `TX_GAS_CAP`
    ///         (env), required, no default: the deploy book's value, which `script/tx_gas_cap.py` probes. The registry's
    ///         constructor argument `txGasCap` and every deploy gate that counted EIP-7825's 2^24 read it. 0 until `_setup`:
    ///         `_deployUARegistry` refuses it by name.
    uint64 internal txGasCap;
    /// @notice This chain's `GovernanceRouter` (`_deployGovRouter`), the factory's one-time `govRouter`; 0 until deployed.
    address internal govRouter;
    /// @notice Its code hash from this build (`_builtHash`), what `configureChain` pins; 0 with no router.
    bytes32 internal govRouterCodeHash;
    /// @notice The release list (chain-neutral spec §6.2, Fable P3-5): `RELEASES_JSON` (default `./releases.json`).
    ///         `RELEASES_WRITE=true` writes it from this deployment (the first chain's); otherwise, when the file exists, the
    ///         deploy refuses a factory, library, release or registrar whose address or code hash differs from its row.
    string internal releasesPath;
    bool internal releasesWrite;
    string internal releasesJson;
    uint256 internal releaseRows;
    /// @notice Set by `_configureChain` on a chain id `chain-uids.json` lists more than once while `SIBLINGS_CONFIGURED`
    ///         is not set: the registrar's run stops after `configureChain` (the sibling order, chain-neutral spec §3.3).
    bool internal configureOnly;
    /// @notice How many `chain-uids.json` rows name this chain id (`_setup`; a test harness leaves it 0).
    uint256 internal chainSiblings;

    /// @notice `UA_VERIFY_BUDGET = min(12 M, ⌊0.7 × the chain's per-transaction gas cap⌋)` (CTR-UA-0023): EIP-7825
    ///         chains (16,777,216) 12 M, Hedera (15 M) 10.5 M.
    uint64 internal constant UA_VERIFY_BUDGET = 12_000_000;
    uint64 internal constant UA_VERIFY_BUDGET_HEDERA = 10_500_000;
    /// @notice Gen-1 caps of the PQ kinds without an ML-DSA precompile (P6c, `test/ua/PqGas.t.sol`, accounts.md §1.15):
    ///         ML-DSA on the registry's cached expanded key (measured valid 4.11 M / 5.80 M; `verifyCached`'s self-call loses
    ///         1/64, so the least working caps are 4,174,074 / 5,893,303 warm, ~5 k more cold, and the caps leave ~73 k (~1.7 %) /
    ///         ~52 k (~0.9 %) over the cold minimum, pinned by `PqGas.t.sol`; ML-DSA-65's
    ///         cap keeps the treasury {mldsa65 ×3} t=2 over the budget), FN-DSA (2.27–2.35 M measured) + ~6 %,
    ///         SLH-DSA above its 1.32 M worst case. Each ≤ 50 % of the 12 M budget (the deploy rule is ≤ 75 %, `_pqKindFits`).
    ///         The margin policy of the ML-DSA caps: the least multiple of 50,000 at least 30,000 above the least working gas of
    ///         the worst accepting input, cold pointers (round 3zh F-2, `PqGas.t.sol` asserts `max + 30,000 <= cap` over the
    ///         `pq_kat.json` row, the `pq_signatures.json` PoP and signatures, `mldsa_cache.json`'s 16-signature batch and its
    ///         exactly-ω-hint signature): 4,187,757 (44) and 5,910,464 (65, the ω row) measured 2026-11-15, under their caps.
    uint64 internal constant CAP_MLDSA44 = 4_250_000;
    uint64 internal constant CAP_MLDSA65 = 5_950_000;
    /// @notice `mldsa87` without a precompile (CTR-UA-0039 Q1 as rewritten by the owner 2026-11-15): `verifyCached` on its
    ///         three-part cache; the worst accepting input (the exactly-ω-hint signature, three cold pointers) least working
    ///         8,772,934 ± 1,000 (`PqGas.t.sol`, 2026-11-15) plus the margin policy above: 8,850,000 (spec MD-11's 8,800,000 came
    ///         from one signature, F-2). 73.75 % of the 12 M budget (≤ 75 %, `_pqKindFits`): enabled on every EIP-7825 chain, not
    ///         on Hedera's 10.5 M (7,875,000 at 75 %).
    uint64 internal constant CAP_MLDSA87 = 8_850_000;
    /// @notice The ML-DSA caps of the precompile path (`MLDSA_PRECOMPILE=on` where the probe passes): `mldsa44` / `mldsa65`
    ///         200,000, the cap of `script/pqz/e2e.py` (`CAP_ML`, P6g; `requireAuthorized` measured 301,776 on the SCaaS
    ///         testnet with the transaction's intrinsic and calldata); `mldsa87` 250,000, PROVISIONAL (spec 2026-11-04-mldsa87
    ///         §4; reset 4's T-GAS on the SCaaS testnet measured ~140,360 execution, `runs/2026-11-15-scaas-testnet-reset4/tgas.py`).
    uint64 internal constant CAP_MLDSA44_PRECOMPILE = 200_000;
    uint64 internal constant CAP_MLDSA65_PRECOMPILE = 200_000;
    uint64 internal constant CAP_FNDSA512 = 2_500_000;
    uint64 internal constant CAP_SLHDSA128S = 1_400_000;
    /// @notice `fndsa1024` (CTR-UA-0040, owner 2026-11-04): pure Solidity on every chain whose budget holds the cap at ≤ 66 % (every
    ///         budget ≥ 7,954,546). PROVISIONAL until T-GAS: the largest NIST KAT verify measured (4,932,967) + 6.4 %, the margin of
    ///         `fndsa512`'s cap (spec 2026-11-04-fndsa1024 F6).
    uint64 internal constant CAP_FNDSA1024 = 5_250_000;
    uint64 internal constant CAP_MLDSA87_PRECOMPILE = 250_000;
    /// @notice `pqz-mlwe` 0x0142 (CTR-PQZ-0013): `PqzKeyVerifier`'s R_REG PoP through the `PQZ` precompile, the cap of
    ///         `script/pqz/e2e.py` (`CAP_PQZ`, the P6g gen-1 registry of the SCaaS testnet).
    uint64 internal constant CAP_PQZ_MLWE = 4_500_000;
    /// `bls12381-multi` (0x0121): `BlsMultiBls12381Verifier.CHECK_GAS` (300,000) + 1/63 + 5,000 plus the call around it with the
    /// stored `p` (up to 12,644 B) as calldata (spec 2026-11-19-bls12381-multi §8.2). Plan Task 9 (`UAGas.t.sol`
    /// `test_T_GAS_blsMultiLeastCap`): the least cap at n = 64, k = 33 is 310,778 on the hot path (`verify`) and 310,823 on a stored
    /// path (`verifyMinimal`), both set by `CHECK_GAS`'s floor; 330,000 keeps 19,177 (6.2 %) over it.
    uint64 internal constant CAP_BLS12381_MULTI = 330_000;

    /// @notice The two flags (fndsa-precompile FP-9, §0 item 7 (e)): `MLDSA_PRECOMPILE` and `FNDSA_PRECOMPILE`, each `on`
    ///         (default) or `off`, read here once; another value refused by name.
    function _pqFlags() internal {
        mldsaPrecompile = _onOff("MLDSA_PRECOMPILE", vm.envOr("MLDSA_PRECOMPILE", string("on")));
        fndsaPrecompile = _onOff("FNDSA_PRECOMPILE", vm.envOr("FNDSA_PRECOMPILE", string("on")));
    }

    function _onOff(string memory name, string memory value) internal pure returns (bool) {
        bytes32 h = keccak256(bytes(value));
        require(h == keccak256("on") || h == keccak256("off"), string.concat(name, ": on or off"));
        return h == keccak256("on");
    }

    /// @notice The five PQ verify kinds in `_pqVerifier`'s index `j`: 0, 1, 2 = `mldsa44`, `mldsa65`, `mldsa87`; 3, 4 =
    ///         `fndsa512`, `fndsa1024`.
    function _pqKind(uint256 j) internal pure returns (uint16) {
        return [UAKinds.MLDSA44, UAKinds.MLDSA65, UAKinds.MLDSA87, UAKinds.FNDSA512, UAKinds.FNDSA1024][j];
    }

    function _pqName(uint256 j) internal pure returns (string memory) {
        return ["mldsa44", "mldsa65", "mldsa87", "fndsa512", "fndsa1024"][j];
    }

    /// @notice Kind `j`'s software path as `pqPaths` and the deploy JSON name it (pq-kind-path KP-1): `cache` for ML-DSA (the
    ///         registry's expanded-key cache), `solidity` for Falcon.
    function _pqSoftware(uint256 j) internal pure returns (string memory) {
        return j < 3 ? "cache" : "solidity";
    }

    /// @notice CTR-UA-0069, NET-EVM-0015: the chain's own precompile of kind `j`, `0x…5caa0012` / `…0013` / `…0014` for
    ///         ML-DSA, `0x…5caa0015` / `…0016` for Falcon. A profile's listing of any other address (EIP-8052's, a Draft
    ///         one) is no candidate (FP-9, FP-16).
    function _pqOwn(uint256 j) internal pure returns (address) {
        return address(uint160(j < 3 ? 0x5caa0012 + j : 0x5caa0015 + j - 3));
    }

    /// @notice FP-9's candidate of kind `j`, from the chain profile alone (`_chainProfile`): its listing under
    ///         `ownPrecompiles.<name>` (`address`, `activation`, the timestamp of the schedule that activates it) on a profile
    ///         with `keepsOwnPrecompiles` true, at the kind's own address. At most one; none otherwise.
    function _pqCandidate(uint256 j) internal view returns (address c, uint256 activation, bool listed) {
        (string memory t, string memory p, bool found) = _chainProfile();
        string memory keeps = string.concat(p, ".keepsOwnPrecompiles");
        if (!found || !vm.keyExistsJson(t, keeps) || !vm.parseJsonBool(t, keeps)) return (address(0), 0, false);
        string memory q = string.concat(p, ".ownPrecompiles.", _pqName(j));
        if (!vm.keyExistsJson(t, q) || vm.parseJsonAddress(t, string.concat(q, ".address")) != _pqOwn(j)) {
            return (address(0), 0, false);
        }
        return (_pqOwn(j), vm.parseJsonUint(t, string.concat(q, ".activation")), true);
    }

    /// @notice The precompile-path cap of kind `j` (ML-DSA: `CAP_MLDSA<x>_PRECOMPILE`; Falcon: the Solidity caps until a
    ///         measurement on the SCaaS testnet sets lower ones, spec FP-10). A test harness overrides it.
    function _pqPrecompileCap(uint256 j) internal view virtual returns (uint64) {
        return [CAP_MLDSA44_PRECOMPILE, CAP_MLDSA65_PRECOMPILE, CAP_MLDSA87_PRECOMPILE, CAP_FNDSA512, CAP_FNDSA1024][j];
    }

    /// @notice The probe rows of kind `j` (FP-6): ML-DSA's `pq_kat.json` EIP-8355 probe (`_mldsaProbe`); Falcon's the
    ///         `vectors/fndsa/verify.json` `ua` rows of the kind marked `probe` `positive` and `twin` (FP-7:
    ///         `<kind>-ua-metatx`, `<kind>-ua-probe-twin`), their `input`s.
    function _pqProbeRows(uint256 j) internal view returns (bytes memory valid, bytes memory invalid) {
        if (j < 3) return _mldsaProbe(j);
        string memory f = vm.readFile("../vectors/fndsa/verify.json");
        for (uint256 n;; ++n) {
            string memory r = string.concat(".ua[", vm.toString(n), "]");
            if (!vm.keyExistsJson(f, r)) break;
            if (
                keccak256(bytes(vm.parseJsonString(f, string.concat(r, ".kind")))) != keccak256(bytes(_pqName(j)))
                    || !vm.keyExistsJson(f, string.concat(r, ".probe"))
            ) continue;
            bytes32 m = keccak256(bytes(vm.parseJsonString(f, string.concat(r, ".probe"))));
            if (m == keccak256("positive")) valid = vm.parseJsonBytes(f, string.concat(r, ".input"));
            if (m == keccak256("twin")) invalid = vm.parseJsonBytes(f, string.concat(r, ".input"));
        }
        require(valid.length != 0 && invalid.length != 0, string.concat("verify.json: no probe rows of ", _pqName(j)));
    }

    /// @notice The init code of kind `j`'s wrapper on candidate `c` at cap `cap` (FP-6): `MldsaVerifier` / `FndsaVerifier`
    ///         with the kind, the candidate, the probe rows and `PqUA.probeGas(kind, cap)`, so the cap is part of the address.
    function _pqWrapperInit(uint256 j, address c, uint64 cap) internal view returns (bytes memory) {
        (bytes memory valid, bytes memory invalid) = _pqProbeRows(j);
        uint16 kind = _pqKind(j);
        bytes memory args = abi.encode(kind, c, valid, invalid, PqUA.probeGas(kind, cap));
        return abi.encodePacked(j < 3 ? type(MldsaVerifier).creationCode : type(FndsaVerifier).creationCode, args);
    }

    /// @notice The wrapper's address: its CREATE2 with `DEPLOY_SALT` through the deterministic deployer, as the chain step
    ///         sends it (`script/pq_verifiers.py` computes the same).
    function _pqWrapper(uint256 j, address c, uint64 cap) internal view returns (address) {
        return vm.computeCreate2Address(salt, keccak256(_pqWrapperInit(j, c, cap)), CREATE2_FACTORY);
    }

    /// @notice FP-9's rule for PQ verify kind `j` (`_pqKind`), the backend only, one function on every generation-1 entry point
    ///         (`_deployUARegistry`): the kind's flag `off`, no candidate (`_pqCandidate`), or the fork block's timestamp
    ///         before the listed activation: the Solidity verifier (ARCH-POS-0018; ML-DSA on the registry's expanded-key cache
    ///         at the cached caps), no precompile address called. A candidate listed and active: the wrapper at the address
    ///         computed here (`_pqWrapper`, at the precompile cap); no code there refuses by name (`PQ_WRAPPER_MISSING
    ///         <kind>`), never Solidity: the wrapper's constructor reverts on a failed probe, so code there is the chain's
    ///         answer. Whether the kind is installed stays `_pqKindFits` and `_cacheFits` (a cap that does not fit `budget`:
    ///         no verifier, 0). Nothing is handed in.
    ///         Spec 2026-12-21-pq-kind-path KP-3, KP-6: on a profile that declares `pqPaths` (`_pqPaths`) the declaration
    ///         alone: a kind declared `precompile` is a candidate at its declared address with no activation, any other
    ///         takes the software path; neither flag is read (`_pqPathsGate` refused them, KP-7).
    function _pqVerifier(uint256 j, uint64 budget) internal returns (address v, uint64 cap) {
        uint16 kind = _pqKind(j);
        (bool declared, bool[5] memory pre, address[5] memory at) = _pqPaths();
        (address c, uint256 activation, bool listed) = declared
            ? (at[j], 0, pre[j])
            : (j < 3 ? mldsaPrecompile : fndsaPrecompile) ? _pqCandidate(j) : (address(0), 0, false);
        if (listed && block.timestamp >= activation) {
            cap = _pqPrecompileCap(j);
            if (!_pqKindFits(cap, budget)) return (address(0), cap);
            v = _pqWrapper(j, c, cap);
            require(
                v.code.length != 0,
                string.concat(
                    "PQ_WRAPPER_MISSING ",
                    vm.toString(abi.encodePacked(kind)),
                    ": no code at ",
                    vm.toString(v),
                    ", the CREATE2 of its wrapper (deploy.sh evm's chain step; fndsa-precompile FP-9)"
                )
            );
            return (v, cap);
        }
        cap = [CAP_MLDSA44, CAP_MLDSA65, CAP_MLDSA87, CAP_FNDSA512, CAP_FNDSA1024][j];
        if (!_pqKindFits(cap, budget)) return (address(0), cap);
        if (j < 3) {
            if (_cacheFits(j)) v = address(new MldsaVerifier{salt: salt}(kind, address(0), "", "", 0));
        } else {
            v = address(new FndsaVerifier{salt: salt}(kind, address(0), "", "", 0));
        }
    }

    /// @notice Spec 2026-12-21-pq-kind-path KP-1, KP-2 (docs/networks/evm.md#pq-paths): the chain profile's
    ///         (`_chainProfile`) `pqPaths`, each PQ verify kind's path: `precompile` with its `address` (20 bytes, non-zero)
    ///         and `source`, or the kind's software path (`cache` for ML-DSA, `solidity` for Falcon) with no address.
    ///         `declared` false: no declaration, the flags and the listing decide as before (KP-8). A malformed one is
    ///         refused `CHAIN_ROW_PQ_PATHS` naming the row and the case, as `script/deploybook.py`'s `pq_paths` does, all its
    ///         cases but a repeated key (forge's JSON reader keeps the last value and reports none: the Python readers'
    ///         case, deploy.sh evm runs it on the run-time profile before forge).
    function _pqPaths() internal view returns (bool declared, bool[5] memory pre, address[5] memory at) {
        (string memory t, string memory p, bool found) = _chainProfile();
        string memory q = string.concat(p, ".pqPaths");
        if (!found || !vm.keyExistsJson(t, q)) return (false, pre, at);
        string memory row = bytes(p).length == 0 ? "run-time profile" : vm.parseJsonString(t, string.concat(p, ".key"));
        string[] memory keys;
        try vm.parseJsonKeys(t, q) returns (string[] memory k) {
            keys = k;
        } catch {
            _pqPathsNo(row, "pqPaths is not an object");
        }
        if (
            vm.keyExistsJson(t, string.concat(p, ".keepsOwnPrecompiles"))
                || vm.keyExistsJson(t, string.concat(p, ".ownPrecompiles"))
        ) {
            _pqPathsNo(row, "pqPaths beside keepsOwnPrecompiles or ownPrecompiles");
        }
        for (uint256 i; i < keys.length; ++i) {
            bool kind;
            for (uint256 j; j < 5; ++j) {
                kind = kind || keccak256(bytes(keys[i])) == keccak256(bytes(_pqName(j)));
            }
            if (!kind) {
                _pqPathsNo(row, string.concat(keys[i], " is no kind (mldsa44, mldsa65, mldsa87, fndsa512, fndsa1024)"));
            }
        }
        for (uint256 j; j < 5; ++j) {
            (pre[j], at[j]) = _pqPathOf(t, string.concat(q, ".", _pqName(j)), row, j);
            for (uint256 i; i < j; ++i) {
                if (pre[i] && pre[j] && at[i] == at[j]) {
                    _pqPathsNo(
                        row, string.concat(_pqName(i), " and ", _pqName(j), " at one address ", vm.toString(at[j]))
                    );
                }
            }
        }
        return (true, pre, at);
    }

    /// @notice `_pqPaths`' check of kind `j`'s entry at `e` of `t`: whether it is `precompile`, and its address.
    function _pqPathOf(string memory t, string memory e, string memory row, uint256 j)
        internal
        view
        returns (bool pre, address at)
    {
        string memory n = _pqName(j);
        if (!vm.keyExistsJson(t, e)) _pqPathsNo(row, string.concat(n, " missing (a row declares all five kinds)"));
        // forge's parseJsonKeys reverts on a string, number, bool, null or array; an empty object goes on to the path check
        // (deploybook.py refuses it there too)
        try vm.parseJsonKeys(t, e) returns (string[] memory) {}
        catch {
            _pqPathsNo(row, string.concat(n, " is not an object"));
        }
        string memory path = _pqJsonString(t, string.concat(e, ".path"));
        string memory soft = _pqSoftware(j);
        pre = keccak256(bytes(path)) == keccak256("precompile");
        if (!pre && keccak256(bytes(path)) != keccak256(bytes(soft))) {
            _pqPathsNo(row, string.concat(n, ".path ", path, " is not precompile or ", soft));
        }
        if (!pre) {
            if (vm.keyExistsJson(t, string.concat(e, ".address"))) {
                _pqPathsNo(row, string.concat(n, ": the software path ", soft, " with an address"));
            }
            return (false, address(0));
        }
        bytes memory a = bytes(_pqJsonString(t, string.concat(e, ".address")));
        bool hex40 = a.length == 42 && a[0] == "0" && a[1] == "x";
        for (uint256 i = 2; hex40 && i < 42; ++i) {
            bytes1 c = a[i];
            hex40 = (c >= "0" && c <= "9") || (c >= "a" && c <= "f") || (c >= "A" && c <= "F");
        }
        if (hex40) at = vm.parseAddress(string(a));
        if (at == address(0)) {
            _pqPathsNo(row, string.concat(n, ": precompile without a 20-byte non-zero address"));
        }
        if (bytes(_pqJsonString(t, string.concat(e, ".source"))).length == 0) {
            _pqPathsNo(row, string.concat(n, ": precompile without its source"));
        }
    }

    /// @notice The string at `key` of `t`; "" where it is missing or not a string.
    function _pqJsonString(string memory t, string memory key) internal view returns (string memory) {
        if (!vm.keyExistsJson(t, key)) return "";
        try vm.parseJsonString(t, key) returns (string memory s) {
            return s;
        } catch {
            return "";
        }
    }

    function _pqPathsNo(string memory row, string memory c) internal pure {
        revert(string.concat("CHAIN_ROW_PQ_PATHS: ", row, ": ", c, " (spec 2026-12-21-pq-kind-path KP-2)"));
    }

    /// @notice KP-2, KP-7, KP-21, before any registry transaction (`_deployUARegistry`): the profile's declaration checked
    ///         (`_pqPaths`); on a declaring profile a set `MLDSA_PRECOMPILE`, `FNDSA_PRECOMPILE` or `DEPLOY_SET`
    ///         (`_pqPathFlagsSet`) refused `PQ_FLAG_WITH_PATHS`, and each address declared `precompile` holding code
    ///         (`_pqCodeAt`) refused `PQ_PRECOMPILE_HAS_CODE <kind>`.
    function _pqPathsGate() internal view {
        (bool declared, bool[5] memory pre, address[5] memory at) = _pqPaths();
        if (!declared) return;
        string memory set = _pqPathFlagsSet();
        require(
            bytes(set).length == 0,
            string.concat(
                "PQ_FLAG_WITH_PATHS: ",
                set,
                " set on a profile that declares pqPaths (spec 2026-12-21-pq-kind-path KP-7)"
            )
        );
        for (uint256 j; j < 5; ++j) {
            require(
                !pre[j] || !_pqCodeAt(at[j]),
                string.concat(
                    "PQ_PRECOMPILE_HAS_CODE ",
                    _pqName(j),
                    ": the declared address ",
                    vm.toString(at[j]),
                    " holds code (spec 2026-12-21-pq-kind-path KP-21)"
                )
            );
        }
    }

    /// @notice KP-7: the names of the variables a declaring profile refuses that this run's environment sets (non-empty),
    ///         comma-separated; "" for none. A test harness overrides it (the process env is shared by parallel tests).
    function _pqPathFlagsSet() internal view virtual returns (string memory set) {
        string[3] memory names = ["MLDSA_PRECOMPILE", "FNDSA_PRECOMPILE", "DEPLOY_SET"];
        for (uint256 i; i < 3; ++i) {
            if (bytes(vm.envOr(names[i], string(""))).length == 0) continue;
            set = bytes(set).length == 0 ? names[i] : string.concat(set, ", ", names[i]);
        }
    }

    /// @notice KP-21's code read: whether `a` holds code on the chain. A test harness overrides it for its etched stand-in.
    function _pqCodeAt(address a) internal view virtual returns (bool) {
        return a.code.length != 0;
    }

    /// @notice FP-16 (owner 2026-12-08, §0 items 6 and 7 (d)): the Draft probe is refused this round. A chain profile
    ///         (`_chainProfile`) with `probe_draft_precompiles` refuses the deploy by name where `DeployBase` reads the profile,
    ///         before any registry transaction, on every generation-1 entry point (`_deployUARegistry`); it replaces
    ///         `DRAFT_PROBE_UNCONFIRMED`. The remedy: remove the flag from the profile.
    function _refuseDraftProbe() internal view {
        (string memory j, string memory p, bool found) = _chainProfile();
        string memory f = string.concat(p, ".probe_draft_precompiles");
        require(
            !found || !vm.keyExistsJson(j, f) || !vm.parseJsonBool(j, f),
            "DRAFT_PROBE_UNAVAILABLE: the chain's profile sets probe_draft_precompiles; Draft addresses are never probed (fndsa-precompile FP-16): remove the flag"
        );
    }

    /// @notice The chain's profile (fndsa-precompile FP-9, "Test profiles"; pool L2 plan controller call 19): its
    ///         `chain-uids.json` row by chain id and `chain_uid` (the word of block 0's hash as the RPC reports it and the chain
    ///         id, `_chainUid`); else, only when `_isTestChain` lists the chain id, the run-time test profile
    ///         (`_runtimeProfile`: one row, `chainId`, `genesisHash` and the profile's fields) whose key is this chain:
    ///         `chainId` equal to `block.chainid` and `ChainUid.derive(genesisHash, chainId)` equal to `chain_uid`. Otherwise
    ///         none, and the table alone decides. `p` is the row's JSON path in `j` (empty: the document's root).
    function _chainProfile() internal view returns (string memory j, string memory p, bool found) {
        j = vm.readFile(_bookTable());
        for (uint256 i;; ++i) {
            p = string.concat(".chains[", vm.toString(i), "]");
            if (!vm.keyExistsJson(j, p)) break;
            if (
                vm.parseJsonUint(j, string.concat(p, ".chainId")) == block.chainid
                    && vm.parseJsonBytes32(j, string.concat(p, ".chainUid")) == uid
            ) return (j, p, true);
        }
        if (!_isTestChain(block.chainid)) return ("", "", false);
        j = _runtimeProfile();
        // review D-4, R1-D-11 (KP-2): a supplied profile's genesisHash is required, `0x` and 64 hex digits, else refused by
        // name as deploy.sh and the chain step refuse it (deploybook.runtime_profile): a missing, short or non-hex one
        // matched no chain and the profile was dropped silently, the flags deciding
        if (bytes(j).length != 0) {
            require(
                vm.keyExistsJson(j, ".genesisHash") && _isHash(bytes(vm.parseJsonString(j, ".genesisHash"))),
                "PQ_PROFILE_GENESIS: the run-time profile's genesisHash is not 32 bytes of 0x-hex"
            );
        }
        if (
            bytes(j).length == 0 || !vm.keyExistsJson(j, ".chainId") || !vm.keyExistsJson(j, ".genesisHash")
                || vm.parseJsonUint(j, ".chainId") != block.chainid
                || ChainUid.derive(vm.parseJsonBytes32(j, ".genesisHash"), block.chainid) != uid
        ) return ("", "", false);
        return (j, "", true);
    }

    /// @notice `0x` and 64 hex digits (either case), as deploybook.runtime_profile's `0x[0-9a-fA-F]{64}`.
    function _isHash(bytes memory g) private pure returns (bool) {
        if (g.length != 66 || g[0] != "0" || g[1] != "x") return false;
        for (uint256 i = 2; i < 66; ++i) {
            bytes1 c = g[i];
            if (!((c >= "0" && c <= "9") || (c >= "a" && c <= "f") || (c >= "A" && c <= "F"))) return false;
        }
        return true;
    }

    /// @notice The run-time test profile: the content of the file `PQ_TEST_PROFILE` names (a JSON object, one profile row),
    ///         written at run time by a local e2e outside the repository, which `deploy.sh` hands to forge as
    ///         `PQ_TEST_PROFILE_JSON` (forge's `fs_permissions` read no file outside the paths `foundry.toml` lists); unset:
    ///         none. Used only under `_chainProfile`'s key rule. A test harness overrides it.
    function _runtimeProfile() internal view virtual returns (string memory) {
        return vm.envOr("PQ_TEST_PROFILE_JSON", string(""));
    }

    /// @notice C5-1, NET-EVM-0006. A release is one CREATE2 of the whole implementation in the registrar's transaction.
    ///         Under EIP-8037 the code deposit is state gas, `STATE_GAS_PER_BYTE` per byte of runtime, on top of the
    ///         regular gas, which EIP-7825 caps at the chain's `txGasCap` (2^24 there; owner X1: `TX_GAS_CAP`). Two gates, chosen by the declared
    ///         `RELEASE_GAS_GATE` (`_publicGate`; Q4 of CTR-MTX-0030, R40), each refusing by name before anything is sent:
    ///         the SCaaS testnet's (`testnet`, the default, the owner's formula): the transaction needs
    ///         `runtime x 1,530 + 2^24` and may not exceed the block gas limit, runtime sizes from `size-baseline/`
    ///         (the contracts over the EIP-170 limit; any other is priced at `EIP170_LIMIT`). At ua-mtx-merge T10:
    ///         `NormalToken` 32,089 B = 65.9 M, `WrappedToken` 42,669 B = 82.1 M, `NormalZetherToken` 40,543 B = 78.8 M,
    ///         `WrappedZetherToken` 51,031 B = 94.9 M, `NormalPqzToken` 46,384 B = 87.7 M, `WrappedPqzToken` 56,223 B =
    ///         102.8 M, `SCaaSDex` 33,399 B = 67.9 M, `UARegistry` 29,710 B = 62.2 M, `UARegistryLib` (since T66b 3.1b split into `UARegistryCoreLib` and `UARegistryAuxLib`) 36,192 B = 72.2 M:
    ///         each fits a 200 M block (the figures move with the baseline; `GovDeploy.t.sol` reads it). A public chain's
    ///         (`public`): the release transaction measured (`_measuredGas`), regular + state x 1.05 within the block
    ///         gas limit and regular x 1.05 < 2^24 (`_checkMeasuredGas`).
    uint256 internal constant STATE_GAS_PER_BYTE = 1530;
    uint256 internal constant EIP170_LIMIT = 24_576;

    /// @notice EIP-7954's code size limit, the default of `CHAIN_CODE_LIMIT` (GD-4).
    uint256 internal constant EIP7954_CODE_LIMIT = 65_536;

    /// @notice The runtime size of contract `name` by the size baseline (`size-baseline/`) (any contract outside it is priced at
    ///         `EIP170_LIMIT`: the size gate refuses one above that limit with no baseline row).
    function _baselineRuntime(string memory name) internal view returns (uint256) {
        (bool found, uint256 v) = sizeBaselineRow(name);
        return found ? v : EIP170_LIMIT;
    }

    /// @notice The block gas limit the release of contract `name` needs.
    function _releaseGasNeed(string memory name) internal view returns (uint256) {
        return _baselineRuntime(name) * STATE_GAS_PER_BYTE + txGasCap;
    }

    /// @notice CTR-GOV-0019, GD-4: the chain's code size limit is declared, never derived from a chain id. `CHAIN_CODE_LIMIT`
    ///         (env), default 65,536 B (EIP-7954); the SCaaS testnet's runbook sets 131,072 (`maxCodeSize` `0x20000`,
    ///         EIP-7954 left out). One rule on every chain. The chain's own limit stays the last word: a deploy it refuses
    ///         fails closed.
    function _chainCodeLimit() internal view virtual returns (uint256) {
        return vm.envOr("CHAIN_CODE_LIMIT", EIP7954_CODE_LIMIT);
    }

    /// @notice Refuses a release whose runtime exceeds `limit`, naming the contract, before anything is sent.
    function _checkCodeFits(string memory name, uint256 limit) internal view {
        uint256 runtime = _baselineRuntime(name);
        if (runtime > limit) {
            revert(
                string.concat(
                    name,
                    " runtime ",
                    vm.toString(runtime),
                    " B > chain code limit ",
                    vm.toString(limit),
                    " B (CHAIN_CODE_LIMIT, CTR-GOV-19)"
                )
            );
        }
    }

    function _checkReleaseGas(string memory name, uint256 limit) internal view {
        uint256 need = _releaseGasNeed(name);
        if (limit < need) {
            revert(
                string.concat(
                    "block gas limit ",
                    vm.toString(limit),
                    " < ",
                    vm.toString(need),
                    " needed to deploy the ",
                    name,
                    " release (NET-EVM-06)"
                )
            );
        }
    }

    /// @notice The block gas limit the deploy gate reads: the chain's actual `block.gaslimit`.
    function _blockGasLimit() internal view virtual returns (uint256) {
        return block.gaslimit;
    }

    /// @notice The SCaaS testnet's gate: refuses before anything is sent when the release's runtime exceeds the chain's
    ///         declared code limit, or the chain's block gas limit cannot hold `runtime x 1,530 + 2^24`.
    function _requireReleaseGas(string memory name) internal view {
        _checkCodeFits(name, _chainCodeLimit());
        _checkReleaseGas(name, _blockGasLimit());
    }

    /// @notice Q4 (CTR-MTX-0030, R40): the gate is declared per deploy, never derived from a chain id (one rule on every
    ///         chain): `RELEASE_GAS_GATE` env, `testnet` (default: the SCaaS testnet's formula, `_requireReleaseGas(name)`)
    ///         or `public` (the measured release transaction). Any other value refuses.
    function _publicGate() internal view virtual returns (bool) {
        bytes32 g = keccak256(bytes(vm.envOr("RELEASE_GAS_GATE", string("testnet"))));
        require(g == keccak256("testnet") || g == keccak256("public"), "RELEASE_GAS_GATE: testnet or public");
        return g == keccak256("public");
    }

    /// @notice The gate of the release `name`, sent next as the call `to.call(data)` (`to` 0: a CREATE2 of the init code
    ///         `data`): on `testnet` `_requireReleaseGas(name)`; on `public` the declared code limit, then the transaction
    ///         measured and checked (`_checkMeasuredGas`), its figures kept in `releaseGas`.
    function _requireReleaseGas(string memory name, address to, bytes memory data) internal {
        if (!_publicGate()) return _requireReleaseGas(name);
        _checkCodeFits(name, _chainCodeLimit());
        (uint256 regular, uint256 state) = _measuredGas(to, data);
        releaseGas[name] = [regular, state];
        _checkMeasuredGas(name, regular, state, _blockGasLimit());
    }

    /// @notice Public wraps plan B6 (review E-4, Codex E-7): before a kind 3 / 5 release is sent, the release run once in a
    ///         snapshot of this simulation (as `_measuredGas`, the broadcast paused, nothing of it sent) and its
    ///         implementation asked both hooks (`PublishGuard.wrapHooks`): a release without them on a factory with the entry
    ///         reverts `PUBLISH_WRAP_HOOKLESS` with its remedy, nothing sent. **UNAUDITED.**
    function _requireWrapHooks(
        OpenFactory f,
        IOpenFactory.TokenKind kind,
        uint64 v,
        bytes memory code,
        bytes memory implArgs
    ) internal {
        if (uint8(kind) != 3 && uint8(kind) != 5) return;
        (VmSafe.CallerMode mode, address sender,) = vm.readCallers();
        bool broadcasting = mode == VmSafe.CallerMode.RecurrentBroadcast;
        if (broadcasting) vm.stopBroadcast();
        else sender = address(this);
        // read before the prank: an argument's external call would take the prank, the deploy then the script's
        bytes32 uid = f.chainUid();
        uint256 snap = vm.snapshotState();
        vm.prank(sender);
        address impl = f.deployTokenImplementation(kind, v, 1, code, implArgs, uid);
        string memory refusal = PublishGuard.wrapHooks(address(f), uint8(kind), impl);
        vm.revertToStateAndDelete(snap);
        if (broadcasting) vm.startBroadcast(sender);
        require(bytes(refusal).length == 0, string.concat(refusal, ": ", PublishGuard.remedy(refusal)));
    }

    /// @notice The measured figures of each release the public gate passed: `[regular, state]`.
    mapping(string => uint256[2]) internal releaseGas;

    /// @notice The release transaction run once in a snapshot of this simulation (the RPC's fork under `forge script`,
    ///         else the local EVM), from the sender that sends it next, then reverted; a broadcast is paused around it, so
    ///         nothing of it is sent. Regular gas is forge's `lastCallGas` (the call is its own transaction under
    ///         `isolate`, intrinsic and calldata included) x 64/63, the gas a CREATE2 frame keeps back
    ///         (`GovDeploy.t.sol`'s method); state gas is EIP-8037's.
    function _measuredGas(address to, bytes memory data) internal returns (uint256 regular, uint256 state) {
        (VmSafe.CallerMode mode, address sender,) = vm.readCallers();
        bool broadcasting = mode == VmSafe.CallerMode.RecurrentBroadcast;
        if (broadcasting) vm.stopBroadcast();
        else sender = address(this);
        uint256 snap = vm.snapshotState();
        if (to == address(0)) (to, data) = (address(new ReleaseProbe()), abi.encodeCall(ReleaseProbe.deploy, (data)));
        vm.prank(sender);
        (bool ok,) = to.call(data);
        Vm.Gas memory g = vm.lastCallGas();
        vm.revertToStateAndDelete(snap);
        if (broadcasting) vm.startBroadcast(sender);
        require(ok && g.gasStateUsed >= 0, "release gas: the measured run reverted");
        return (g.gasTotalUsed * 64 / 63, uint256(int256(g.gasStateUsed)));
    }

    /// @notice The public-chain gate (Q4, R40): a release fits when `(regular + state) x 1.05` (the gas limit the deploy sends,
    ///         `DeploySend.s.sol`, NET-EVM-0011; EIP-8037: a transaction is included only if regular + state fits, never by
    ///         a block's `gas_used`) is within the chain's block gas limit, and `regular x 1.05 < 2^24` (EIP-7825).
    function _checkMeasuredGas(string memory name, uint256 regular, uint256 state, uint256 limit) internal view {
        uint256 asked = (regular + state) * 105 / 100;
        if (regular * 105 / 100 >= txGasCap) {
            revert(
                string.concat(
                    name,
                    " release: regular gas x 1.05 = ",
                    vm.toString(regular * 105 / 100),
                    " >= txGasCap ",
                    vm.toString(uint256(txGasCap)),
                    " (EIP-7825, NET-EVM-06)"
                )
            );
        }
        if (limit < asked) {
            revert(
                string.concat(
                    "block gas limit ",
                    vm.toString(limit),
                    " < ",
                    vm.toString(asked),
                    " asked by the ",
                    name,
                    " release (measured regular + state x 1.05, NET-EVM-06)"
                )
            );
        }
        console.log(
            string.concat(
                "release gas | ",
                name,
                " | regular ",
                vm.toString(regular),
                " | state ",
                vm.toString(state),
                " | asked ",
                vm.toString(asked),
                " | block gas limit ",
                vm.toString(limit)
            )
        );
    }

    /// @notice Call first in `run()`, before the broadcast.
    function _setup() internal {
        salt = vm.envOr("DEPLOY_SALT", keccak256("scaas.deploy.v1"));
        txGasCap = _txGasCapEnv();
        deployZether = vm.envOr("DEPLOY_ZETHER", false);
        deployWrapped = vm.envOr("DEPLOY_WRAPPED", false);
        deployRegulated = vm.envOr("DEPLOY_REGULATED", false);
        deployPqChat = vm.envOr("DEPLOY_PQCHAT", false);
        deployPqVault = vm.envOr("DEPLOY_PQVAULT", false);
        deployPqz = vm.envOr("DEPLOY_PQZ", false);
        pqzKeyVerifier = vm.envOr("PQZ_KEY_VERIFIER", address(0));
        _pqFlags();
        complianceAdmin = vm.envOr("COMPLIANCE_ADMIN", bytes32(0));
        require(
            !deployRegulated || complianceAdmin != bytes32(0),
            "COMPLIANCE_ADMIN: a UA id (bytes32), required with DEPLOY_REGULATED"
        );
        factoryAdminNext = vm.envOr("FACTORY_ADMIN_NEXT", bytes32(0));
        _bothMaxPayees(); // SAU-0022: a value no release takes is refused here, before anything is sent
        noticePeriod = _checkedNotice(block.chainid, vm.envOr("NOTICE_PERIOD", _defaultNotice(block.chainid)));
        uid = _chainUid();
        releasesPath = vm.envOr("RELEASES_JSON", string("./releases.json"));
        releasesWrite = vm.envOr("RELEASES_WRITE", false);
        bool listedUid;
        (chainSiblings, listedUid) = _chainUidListed();
        require(
            chainSiblings == 0 || listedUid,
            "chain_uid is not chain-uids.json's derived word for this chain id (NET-ALL-22)"
        );
        require(
            CREATE2_FACTORY.code.length != 0,
            "no deterministic CREATE2 deployer at 0x4e59b44847b379578588920ca78fbf26c0b4956c (runbook NET-EVM-05)"
        );
    }

    function _defaultNotice(uint256 c) internal pure returns (uint256) {
        return !_isTestChain(c) ? 3 days : c == 22779 ? 10 minutes : 0;
    }

    /// @dev The period is immutable: a mainnet never gets a factory with a short notice (review 5g-Z2 P2-4, owner
    ///      2026-10-20); no silent `uint64` truncation.
    function _checkedNotice(uint256 c, uint256 notice) internal pure returns (uint64) {
        require(notice <= type(uint64).max, "NOTICE_PERIOD exceeds uint64");
        require(
            _isTestChain(c) || notice >= 3 days, "NOTICE_PERIOD below 3 days on a mainnet (not a listed test chain)"
        );
        return uint64(notice);
    }

    /// @notice The test / dev chains (owner ruling 2026-10-20), a fixed list: local dev (31337, 1337), the node e2e's
    ///         anvils (31900–31999), the SCaaS testnet 22779 and the two local chains 22780, 22781 (local-chain.sh),
    ///         Hedera 296–298 and the public testnets of chain-uids.json (Ethereum Sepolia, Hoodi, Holesky; ETC Mordor; BSC, Gnosis Chiado, Polygon Amoy, Base, Celo Sepolia and Alfajores, OP,
    ///         Arbitrum, Avalanche Fuji, Linea). Every other chain is a mainnet.
    function _isTestChain(uint256 c) internal pure returns (bool) {
        if (
            c == 31337 || c == 1337 || (c >= 31900 && c <= 31999) || (c >= 22779 && c <= 22781)
                || (c >= 296 && c <= 298)
        ) {
            return true;
        }
        uint32[14] memory t = [
            uint32(11155111),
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
            59141
        ];
        for (uint256 i; i < t.length; ++i) {
            if (c == t[i]) return true;
        }
        return false;
    }

    /// @notice PWR-0016's self-check: a fresh factory's `publicWraps` answers six zeros (the native coin's, `address(0)`,
    ///         as for any underlying); nothing is created.
    function _publicWrapsNone(OpenFactory f) internal view {
        address[6] memory w = f.publicWraps(address(0));
        for (uint256 i; i < 6; ++i) {
            require(w[i] == address(0), "PWR-0016: a fresh factory's publicWraps answers six zeros");
        }
    }

    /// @notice The token factory (`noticePeriod`; its library `OpenFactoryLib`, G-3's size split) and the UA registry (`_deployUARegistry`, with its libraries `UARegistryCoreLib`, `UARegistryAuxLib`, `UARegistryRegLib` and `UARegistryPayLib`) by CREATE2; when the deployer
    ///         is the registrar (plan 5g-Z2: only the factory deploys releases), env version 1 of `NORMAL` and of the DEX
    ///         (`_env`: the factory, `chain_uid`, the registry, the `SmartKeyAccount` implementation, Hedera, the linked
    ///         libraries with their code hashes), then the `NORMAL` release (on that registry: the UA ledger, CTR-UA-0018)
    ///         and the `SCaaSDex` release, each version 1; otherwise the registrar publishes and deploys them later from
    ///         the same init code. Writes `token_factory`, `open_factory_lib`, `implementation_normal`, `dex_implementation`, `ua_registry`,
    ///         `ua_registry_core_lib`, `ua_registry_aux_lib`,
    ///         `relay_fee_router`, `relay_fee_executor`, `governance_router`, `chain_uid` into the JSON object `"deploy"`; with
    ///         `DEPLOY_WRAPPED` also the `WRAPPED` release (`_deployWrapped`, GD-12), with `DEPLOY_ZETHER` the Zether stack
    ///         (`_deployZether`, not on Hedera). NORMAL and `WRAPPED` both exceed EIP-170 (the UA ledger).
    ///         Each release is refused first when its runtime exceeds the chain's declared `CHAIN_CODE_LIMIT`
    ///         (`_checkCodeFits`, CTR-GOV-0019, GD-4).
    function _deployTokenFactory(address registrar, bool register, address smartKeyAccountImpl, bool isHedera)
        internal
        returns (OpenFactory f)
    {
        if (deployZether) {
            require(!isHedera, "DEPLOY_ZETHER: not on Hedera (ZetherLayer refuses a Hedera env)");
            (bool bls,) = _precompiles(); // fail before deploying anything (CTR-ZTH-0052: the only chain requirement)
            require( // pq-kind-path KP-17: by name, before any creation of the run
                bls,
                "ZETHER_NO_EIP2537: DEPLOY_ZETHER where the probe does not pass EIP-2537 (BLS12-381 precompiles; CTR-ZTH-0052)"
            );
        }
        // round 3r (spec §6, §13.10) and G1 (CTR-GOV-0033): the factory first (the registrar's native id is its only constructor
        // argument, its first admin, and its address depends on nothing else), then the relay pair under RELAY_SALT (reused
        // when there), the UA registry, the router naming the factory, the compliance registry and ZetherStatements; this
        // chain's values are the factory's one-time `configureChain`, then the directory (`setChainEntries`). The admin
        // deploys the releases itself: its own deploy is its own approval (spec §5.6).
        // Each step below keeps nothing in memory for a later one (its results are values, the JSON lives in forge): the free
        // pointer goes back to `fmp` after each, so the frame's memory peaks at the largest step instead of their sum.
        uint256 fmp = _freePointer();
        f = new OpenFactory{salt: salt}(MetaTxLib.pad(registrar));
        UARegistry reg = _deployShared(address(f), smartKeyAccountImpl, isHedera);
        _restoreFreePointer(fmp);
        if (register) _configureChain(f, registrar);
        if (register && !configureOnly) _writeDirectory(f, reg);
        vm.serializeAddress("deploy", "token_factory", address(f));
        vm.serializeAddress("deploy", "open_factory_lib", address(OpenFactoryLib)); // linked: in the factory's init code
        // public wraps spec PWR-0016: the self-check of a fresh factory; no script creates a public wrap (the community does)
        _publicWrapsNone(f);
        if (register && !configureOnly) {
            // the link closure of NormalToken's release (task 6; T66b §4.5: its body modules' link references): MtxPipelineLib,
            // which links HederaLib, GovernanceLib and RoleHolderLevelLib (TradeLib's code is compiled into the module T)
            address[] memory libs = new address[](4);
            (libs[0], libs[1], libs[2]) = (address(GovernanceLib), address(HederaLib), address(MtxPipelineLib));
            libs[3] = address(RoleHolderLevelLib);
            _libRows(libs);
            address none = _kindRelease(
                f,
                IOpenFactory.TokenKind.NORMAL,
                "NormalToken",
                type(NormalToken).creationCode,
                "",
                _env(f, address(reg), smartKeyAccountImpl, isHedera, new address[](0), libs)
            );
            _gateInstance(f, none, f.tokenEnvOf(IOpenFactory.TokenKind.NORMAL, 1)); // one instance's chainUid (§6.2)
            vm.serializeAddress("deploy", "implementation_normal", none);
            // The DEX release (CTR-DEX-0024): clones come from `createDex`; DEX version 1.
            address[] memory dexLibs = new address[](3);
            (dexLibs[0], dexLibs[1], dexLibs[2]) =
            (address(GovernanceLib), address(TradeLib), address(RoleHolderLevelLib));
            // T66b §4.2, the liquidity spec §9.1: the DEX's governance and liquidity modules first, pinned in the DEX env beside
            // the libraries, named in `implArgs` in that order
            address[] memory dexModules = new address[](2);
            dexModules[0] = _module("SCaaSDexAdmin.sol:SCaaSDexGovernanceModule", abi.encode(address(f), bytes("")), 0);
            dexModules[1] =
                _module("SCaaSDexLiquidityModule.sol:SCaaSDexLiquidityModule", abi.encode(address(f), bytes("")), 0);
            bytes memory dexArgs = abi.encode(ImplArgs(dexModules));
            _publishDexEnv(f, smartKeyAccountImpl, isHedera, dexLibs, dexModules);
            vm.serializeAddress("deploy", "dex_implementation", _dexRelease(f, dexArgs));
        }
        _restoreFreePointer(fmp);
        if (deployWrapped && register && !configureOnly) {
            _deployWrapped(f, address(reg), smartKeyAccountImpl, isHedera);
            _restoreFreePointer(fmp);
        }
        if (deployRegulated && register && !configureOnly) {
            _deployRegulated(f, address(reg), smartKeyAccountImpl, isHedera);
            _restoreFreePointer(fmp);
        }
        if (deployPqChat && register && !configureOnly) _deployPqChat(f, address(reg));
        _restoreFreePointer(fmp);
        if (deployPqVault && register && !configureOnly) _deployPqVault(f, address(reg));
        _restoreFreePointer(fmp);
        if (deployPqz && register && !configureOnly) _deployPqz(f, address(reg), smartKeyAccountImpl, isHedera);
        _restoreFreePointer(fmp);
        if (deployZether && !configureOnly) _deployZether(f, register, smartKeyAccountImpl, address(reg));
        _restoreFreePointer(fmp);
        if (register && !configureOnly && factoryAdminNext != bytes32(0)) {
            f.transferAdmin(factoryAdminNext, f.chainUid());
        }
        if (register) {
            require(
                f.admin() == MetaTxLib.pad(registrar)
                    && f.pendingAdmin() == (configureOnly ? bytes32(0) : factoryAdminNext),
                "factory admin gate (admin, pendingAdmin)"
            );
        }
        vm.serializeBytes32("deploy", "factory_admin", f.admin());
        vm.serializeBytes32("deploy", "factory_pending_admin", f.pendingAdmin());
        vm.serializeBytes32("deploy", "chain_uid", uid);
    }

    /// @notice DEX env 1: the libraries and the modules, under the factory's chain word (CTR-GOV-0027; its own frame: the
    ///         caller's stack is full).
    function _publishDexEnv(
        OpenFactory f,
        address smartKeyAccountImpl,
        bool isHedera,
        address[] memory dexLibs,
        address[] memory dexModules
    ) internal {
        f.publishDexEnv(
            1,
            uid,
            _withModules(_env(f, address(0), smartKeyAccountImpl, isHedera, new address[](0), dexLibs), dexModules)
        );
    }

    /// @notice The shared contracts after the factory, before `configureChain` (spec §13.10; G1, CTR-GOV-0033): the relay pair under
    ///         `RELAY_SALT` (reused when there), the UA registry, the router naming `factory` (before every release: its
    ///         address is in the env), the `ComplianceRegistry` with
    ///         `DEPLOY_REGULATED`, `ZetherStatements` with `DEPLOY_ZETHER`.
    function _deployShared(address factory, address smartKeyAccountImpl, bool isHedera)
        internal
        returns (UARegistry reg)
    {
        (relayFeeRouter, relayFeeExecutor) = _deployRelayFeeRouter();
        reg = _deployUARegistry(smartKeyAccountImpl, isHedera);
        _deployGovRouter(address(reg), smartKeyAccountImpl, isHedera, factory);
        if (deployRegulated) complianceRegistry = _deployComplianceRegistry();
        if (deployZether) zetherStatements = address(new ZetherStatements{salt: salt}());
    }

    /// @notice `setChainEntries` of what `_deployShared` left (0 leaves an entry open), then the gate: `directory()` equals
    ///         what this run deployed (spec §13.7).
    ///         Every expected code hash comes from this build (spec §13.7; Fable 3r3s3t P3-6), never from an address alone:
    ///         `keccak256(runtimeCode)` for a contract without immutables, else the code at this build's CREATE2 address of
    ///         its init code (`_builtHash`; the executor: the router's CREATE at nonce 1).
    function _writeDirectory(OpenFactory f, UARegistry reg) internal {
        require(relayFeeExecutor == vm.computeCreateAddress(relayFeeRouter, 1), "relay executor: not this build's");
        f.setChainEntries(
            IOpenFactory.ChainEntries(
                relayFeeRouter,
                _builtHash(relayFeeRouter, type(RelayFeeRouter).creationCode, RELAY_SALT),
                relayFeeExecutor.codehash,
                complianceRegistry,
                complianceRegistry == address(0) ? bytes32(0) : _complianceRegistryCodehash(),
                accountFactory,
                _builtHash(
                    accountFactory, abi.encodePacked(type(SmartKeyAccountFactory).creationCode, abi.encode(uid)), salt
                ),
                zetherStatements,
                zetherStatements == address(0) ? bytes32(0) : keccak256(type(ZetherStatements).runtimeCode)
            ),
            f.chainUid()
        );
        IOpenFactory.Directory memory d = f.directory();
        require(
            d.uaRegistry == address(reg) && d.govRouter == govRouter && d.relayFeeRouter == relayFeeRouter
                && d.relayFeeExecutor == relayFeeExecutor && d.complianceRegistry == complianceRegistry
                && d.smartKeyAccountFactory == accountFactory && d.zetherStatements == zetherStatements,
            "directory gate"
        );
    }

    /// @notice The code hash of `at` only when `at` is this build's CREATE2 address of `initCode` under `s` (the init code
    ///         fixes the runtime, immutables included); 0 for 0. Fable 3r3s3t P3-6.
    function _builtHash(address at, bytes memory initCode, bytes32 s) internal view returns (bytes32) {
        if (at == address(0)) return bytes32(0);
        address d = vm.isContext(VmSafe.ForgeContext.ScriptGroup) ? CREATE2_FACTORY : address(this);
        require(
            at == vm.computeCreate2Address(s, keccak256(initCode), d), "code hash: not this build's CREATE2 address"
        );
        return at.codehash;
    }

    /// @notice Plan 3c T92 (UA-7 D22, topics spec §11): `PqChat` on the factory's generic path, with no factory code: its
    ///         body module `PqChatTopics` (CTR-TOK-0030, 3C-D2) by CREATE2 with `DEPLOY_SALT` (`_module`, its own gate), the
    ///         class env 1 of `(3, 0)` (the registry; `params[0]` the chain's declared code-size limit, `CHAIN_CODE_LIMIT`;
    ///         the module pinned in `libs`), release 1 from the chain-neutral init code with `implArgs` naming the module,
    ///         the `(3, 0)` switch on, and one instance owned by no UA when the notice period lets it be created now (JSON
    ///         `pqchat_instance`; else created after the notice period by anyone, `createInstance`). JSON
    ///         `pqchat_implementation`, `pqchat_record_lib` (CTR-CHAT-0032: the linked library, pinned first in `libs`),
    ///         `pqchat_topics`, `pqchat_tree` (CTR-CHAT-0026), `pqchat_tree_views`, `pqchat_tree_members` (owner 2026-11-24).
    ///         **UNAUDITED.**
    function _deployPqChat(OpenFactory f, address reg) internal {
        address topics = _module("PqChatTopics.sol:PqChatTopics", abi.encode(address(f)), 3, 0);
        address tree = _module("PqChatTree.sol:PqChatTree", abi.encode(address(f)), 3, 0); // CTR-CHAT-0026
        address views = _module("PqChatTreeViews.sol:PqChatTreeViews", abi.encode(address(f)), 3, 0); // owner 2026-11-24
        address members = _module("PqChatTreeMembers.sol:PqChatTreeMembers", abi.encode(address(f)), 3, 0); // owner 2026-11-24
        address[] memory pqLibs = new address[](1);
        pqLibs[0] = address(PqChatLib); // CTR-CHAT-0032: the release's link closure, linked by forge
        _libRows(pqLibs);
        f.publishClassEnv(3, 0, 1, f.chainUid(), _pqchatEnv(reg, topics, tree, views, members));
        address impl = _pqchatRelease(f, abi.encode(topics, tree, views, members));
        f.setClassKindEnabled(3, 0, true, f.chainUid());
        vm.serializeAddress("deploy", "pqchat_record_lib", address(PqChatLib));
        vm.serializeAddress("deploy", "pqchat_topics", topics);
        vm.serializeAddress("deploy", "pqchat_tree", tree);
        vm.serializeAddress("deploy", "pqchat_tree_views", views);
        vm.serializeAddress("deploy", "pqchat_tree_members", members);
        vm.serializeAddress("deploy", "pqchat_implementation", impl);
        IOpenFactory.ReleaseId memory id = IOpenFactory.ReleaseId(3, 0, 1);
        if (f.classReleaseOf(id).usableFrom <= block.timestamp) {
            address inst = f.createInstance(
                id, keccak256("scaas.pqchat.instance.1"), abi.encodeCall(IPqChat.initialize, (bytes32(0), 2))
            );
            vm.serializeAddress("deploy", "pqchat_instance", inst);
        }
    }

    /// @notice PqVault plan V7 (CTR-PQV-0002, CTR-PQV-0013): `PqVault` on the factory's generic path, as `PqChat` with no body module:
    ///         the class env 1 of `(4, 0)` (the registry; `params[0]` the chain's declared code-size limit, `CHAIN_CODE_LIMIT`),
    ///         release 1 from the chain-neutral init code with empty `implArgs`, the `(4, 0)` switch on, and one instance owned by
    ///         no UA when the notice period lets it be created now (JSON `pqvault_instance`; else created after the notice period
    ///         by anyone). JSON `pqvault_implementation`. **UNAUDITED.**
    function _deployPqVault(OpenFactory f, address reg) internal {
        IFactoryToken.Env memory e;
        e.registry = reg;
        e.params = new bytes32[](1);
        e.params[0] = bytes32(_chainCodeLimit());
        f.publishClassEnv(4, 0, 1, f.chainUid(), e);
        IOpenFactory.ReleaseId memory id = IOpenFactory.ReleaseId(4, 0, 1);
        bytes memory code = type(PqVault).creationCode;
        bytes memory call = abi.encodeCall(
            f.deployImplementation,
            (id, 1, IPqVault.initialize.selector, type(IPqVault).interfaceId, code, "", f.chainUid())
        );
        _requireReleaseGas("PqVault", address(f), call);
        address impl = f.deployImplementation(
            id, 1, IPqVault.initialize.selector, type(IPqVault).interfaceId, code, "", f.chainUid()
        );
        _releaseRow(
            "PqVault",
            4,
            0,
            1,
            impl,
            keccak256(abi.encodePacked(code, abi.encode(id, address(f), bytes("")))),
            keccak256("")
        );
        f.setClassKindEnabled(4, 0, true, f.chainUid());
        vm.serializeAddress("deploy", "pqvault_implementation", impl);
        if (f.classReleaseOf(id).usableFrom <= block.timestamp) {
            address inst = f.createInstance(
                id, keccak256("scaas.pqvault.instance.1"), abi.encodeCall(IPqVault.initialize, (bytes32(0)))
            );
            vm.serializeAddress("deploy", "pqvault_instance", inst);
        }
    }

    /// @notice The class env 1 of `(3, 0)`: the registry, `params[0]` the declared code-size limit; in `libs` the release's
    ///         link closure (`PqChatLib`, CTR-CHAT-0032), then the body modules in `modules()` order (T66b §4.5).
    function _pqchatEnv(address reg, address topics, address tree, address views, address members)
        internal
        view
        returns (IFactoryToken.Env memory e)
    {
        e.registry = reg;
        e.params = new bytes32[](1);
        e.params[0] = bytes32(_chainCodeLimit());
        e.libs = new address[](5);
        (e.libs[0], e.libs[1], e.libs[2], e.libs[3], e.libs[4]) = (address(PqChatLib), topics, tree, views, members);
        e.libCodeHashes = new bytes32[](5);
        for (uint256 i; i < 5; ++i) {
            e.libCodeHashes[i] = e.libs[i].codehash;
        }
    }

    /// @notice DEX release 1 on env 1 after its gate, with the factory's chain word (Fable recheck-2 P3-1); its release row.
    function _dexRelease(OpenFactory f, bytes memory dexArgs) internal returns (address dexImpl) {
        bytes memory dexCode = type(SCaaSDex).creationCode;
        bytes32 u = f.chainUid();
        _requireReleaseGas(
            "SCaaSDex", address(f), abi.encodeCall(f.deployDexImplementation, (1, 1, dexCode, dexArgs, u))
        );
        dexImpl = f.deployDexImplementation(1, 1, dexCode, dexArgs, u);
        _releaseRow(
            "SCaaSDex",
            2,
            0,
            1,
            dexImpl,
            keccak256(abi.encodePacked(dexCode, abi.encode(address(f), dexArgs))),
            keccak256(dexArgs)
        );
    }

    /// @notice Release 1 of `(3, 0)` after its gate, `implArgs` naming the module; its row in the release list.
    function _pqchatRelease(OpenFactory f, bytes memory args) internal returns (address impl) {
        IOpenFactory.ReleaseId memory id = IOpenFactory.ReleaseId(3, 0, 1);
        bytes memory code = type(PqChat).creationCode;
        _requireReleaseGas(
            "PqChat",
            address(f),
            abi.encodeCall(
                f.deployImplementation,
                (id, 1, IPqChat.initialize.selector, type(IPqChat).interfaceId, code, args, f.chainUid())
            )
        );
        impl = f.deployImplementation(
            id, 1, IPqChat.initialize.selector, type(IPqChat).interfaceId, code, args, f.chainUid()
        );
        _releaseRow(
            "PqChat",
            3,
            0,
            1,
            impl,
            keccak256(abi.encodePacked(code, abi.encode(id, address(f), args))),
            keccak256(args)
        );
    }

    /// @notice GD-12 (CTR-GOV-0019: every kind runs on the SCaaS testnet), in the form of `_deployZether`: env version 1 of
    ///         `WRAPPED` (the UA registry, the `SmartKeyAccount` implementation, Hedera, the link closure with `WrappedLib`, the
    ///         router), the release, version 1, refused first by `_requireReleaseGas`; the kind is on from the factory's start.
    ///         JSON `implementation_wrapped`. The release is above EIP-170: `CHAIN_CODE_LIMIT` must hold it.
    function _deployWrapped(OpenFactory f, address reg, address smartKeyAccountImpl, bool isHedera) internal {
        address[] memory libs = new address[](5);
        (libs[0], libs[1], libs[2], libs[3], libs[4]) =
        (
            address(GovernanceLib),
            address(HederaLib),
            address(MtxPipelineLib),
            address(RoleHolderLevelLib),
            address(WrappedLib)
        );
        address w = _kindRelease(
            f,
            IOpenFactory.TokenKind.WRAPPED,
            "WrappedToken",
            type(WrappedToken).creationCode,
            "",
            _env(f, reg, smartKeyAccountImpl, isHedera, new address[](0), libs)
        );
        vm.serializeAddress("deploy", "implementation_wrapped", w);
    }

    /// @notice Regulated-kinds spec §6.1, in the form of `_deployWrapped`: env version 1 of `NORMAL_REGULATED` (8) and of
    ///         `WRAPPED_REGULATED` (9), each its base kind's link closure with `RegulatedLib` added (which links only
    ///         `GovernanceLib`, already in it), the releases, version 1, each refused first by `_requireReleaseGas`, then both
    ///         kinds enabled (plan T28). JSON `implementation_normal_regulated`, `implementation_wrapped_regulated`. Hedera
    ///         takes both (`IS_HEDERA` from the env). The confidential regulated kinds deploy with their stacks (10, 11 under
    ///         `DEPLOY_ZETHER`, `_deployZetherRegulated`; 12, 13 by `script/pqz/e2e.py`). Each release's `implArgs` is `abi.encode(COMPLIANCE_REGISTRY_CODEHASH)`,
    ///         the canonical `ComplianceRegistry` runtime's code hash (spec §5, F-11; plan T29): a token naming a registry of
    ///         other code is refused at init. The registry itself: `_deployComplianceRegistry` (plan T33).
    function _deployRegulated(OpenFactory f, address reg, address smartKeyAccountImpl, bool isHedera) internal {
        address[] memory libs = new address[](5);
        (libs[0], libs[1], libs[2], libs[3], libs[4]) =
        (
            address(GovernanceLib),
            address(HederaLib),
            address(MtxPipelineLib),
            address(RoleHolderLevelLib),
            address(RegulatedLib)
        );
        bytes memory coreArgs = abi.encode(_complianceRegistryCodehash());
        address n = _kindRelease(
            f,
            IOpenFactory.TokenKind.NORMAL_REGULATED,
            "NormalRegulatedToken",
            type(NormalRegulatedToken).creationCode,
            coreArgs,
            _env(f, reg, smartKeyAccountImpl, isHedera, new address[](0), libs)
        );
        vm.serializeAddress("deploy", "implementation_normal_regulated", n);
        libs = new address[](6);
        (libs[0], libs[1], libs[2], libs[3], libs[4], libs[5]) =
        (
            address(GovernanceLib),
            address(HederaLib),
            address(MtxPipelineLib),
            address(RoleHolderLevelLib),
            address(WrappedLib),
            address(RegulatedLib)
        );
        address w = _kindRelease(
            f,
            IOpenFactory.TokenKind.WRAPPED_REGULATED,
            "WrappedRegulatedToken",
            type(WrappedRegulatedToken).creationCode,
            coreArgs,
            _env(f, reg, smartKeyAccountImpl, isHedera, new address[](0), libs)
        );
        vm.serializeAddress("deploy", "implementation_wrapped_regulated", w);
        f.setTokenKindEnabled(IOpenFactory.TokenKind.NORMAL_REGULATED, true, f.chainUid());
        f.setTokenKindEnabled(IOpenFactory.TokenKind.WRAPPED_REGULATED, true, f.chainUid());
    }

    /// @notice Regulated-kinds spec §6.1 (F-21, plan T33), under `DEPLOY_REGULATED`: the canonical `ComplianceRegistry` by
    ///         CREATE2, after the chain's router (round 3r, spec §5.3: its router is a constructor argument, written once),
    ///         its admin the native id of `COMPLIANCE_ADMIN` (none refused by the registry's own constructor, `AdminZero`;
    ///         any account, round 3r) and its router `govRouter`; its runtime the code every regulated release pins
    ///         (`COMPLIANCE_REGISTRY_CODEHASH`, F-11), equal for every admin and router. JSON `compliance_registry`,
    ///         `compliance_registry_codehash`. Not a release: no factory; its `chainUid()` the run's (CTR-GOV-0027); the code pin is its gate. The
    ///         `ELIGIBLE_CONTRACT` rows of a DEX venue (`createDex`, after this deploy) and of its `puller()` are the admin's
    ///         own `setCompliance` call: this script holds no key of the admin.
    function _deployComplianceRegistry() internal returns (address) {
        ComplianceRegistry r = new ComplianceRegistry{salt: salt}(complianceAdmin, govRouter, uid);
        require(
            address(r).codehash == _complianceRegistryCodehash(),
            "ComplianceRegistry: code differs from COMPLIANCE_REGISTRY_CODEHASH (F-11)"
        );
        vm.serializeAddress("deploy", "compliance_registry", address(r));
        vm.serializeBytes32("deploy", "compliance_registry_codehash", address(r).codehash);
        return address(r);
    }

    /// @notice The canonical `ComplianceRegistry` runtime's code hash, every regulated release's `implArgs` (spec §5, F-11).
    function _complianceRegistryCodehash() internal pure returns (bytes32) {
        return keccak256(type(ComplianceRegistry).runtimeCode);
    }

    /// @notice `RelayFeeRouter` (CTR-MTX-0027) by CREATE2 under `RELAY_SALT`, the same address on every chain and stack (no
    ///         constructor argument, no `chainUid()`: it is stateless), reused when its code is there (spec §13.2); its
    ///         executor is its CREATE at nonce 1. JSON `relay_fee_router`, `relay_fee_executor`.
    function _deployRelayFeeRouter() internal returns (address, address ex) {
        address d = vm.isContext(VmSafe.ForgeContext.ScriptGroup) ? CREATE2_FACTORY : address(this);
        address p = vm.computeCreate2Address(RELAY_SALT, keccak256(type(RelayFeeRouter).creationCode), d);
        RelayFeeRouter rf = p.code.length != 0 ? RelayFeeRouter(p) : new RelayFeeRouter{salt: RELAY_SALT}();
        ex = rf.EXECUTOR();
        require(ex.code.length != 0 && RelayFeeExecutor(ex).ROUTER() == address(rf), "RelayFeeRouter executor");
        vm.serializeAddress("deploy", "relay_fee_router", address(rf));
        vm.serializeAddress("deploy", "relay_fee_executor", ex);
        return (address(rf), ex);
    }

    /// @notice The chain's `GovernanceRouter` (CTR-GOV-0015 Change, owner 2026-11-04; plan T11) by CREATE2: no owner, no
    ///         state, `chain_uid` and the UA registry in its constructor, so one predictable address per chain. Deployed
    ///         before the releases, whose `Env.govRouter` names it. JSON `governance_router`. **UNAUDITED.**
    function _deployGovRouter(address reg, address smartKeyAccountImpl, bool isHedera, address factory) internal {
        GovernanceRouter r = new GovernanceRouter{salt: salt}(uid, reg, smartKeyAccountImpl, isHedera, factory);
        _gate(address(r));
        require(r.factory() == factory && factory.code.length != 0, "router: names this run's factory (CTR-GOV-33)");
        govRouter = address(r);
        govRouterCodeHash = _builtHash(
            govRouter,
            abi.encodePacked(
                type(GovernanceRouter).creationCode, abi.encode(uid, reg, smartKeyAccountImpl, isHedera, factory)
            ),
            salt
        );
        vm.serializeAddress("deploy", "governance_router", govRouter);
    }

    /// @notice The factory's release of `kind`, version 1 on env 1, with its `implArgs` (T66b: `kindImplArgs`), after its gate
    ///         (`_requireReleaseGas`). A PQZ kind's is the next version: its first, or one with another payee cap (SAU-0022), its
    ///         row then named `<name>_v<version>`.
    function _release(
        OpenFactory f,
        IOpenFactory.TokenKind kind,
        string memory name,
        bytes memory code,
        bytes memory implArgs
    ) internal returns (address) {
        uint64 v = _isPqzKind(uint8(kind)) ? f.latestVersion(kind) + 1 : 1;
        address at = _publish(f, kind, v, name, code, implArgs);
        if (v != 1) name = string.concat(name, "_v", vm.toString(v));
        _taxFields(f, kind, name);
        _capField(kind, name, at);
        _releaseRow(
            name,
            1,
            uint8(kind),
            v,
            at,
            keccak256(abi.encodePacked(code, abi.encode(address(f), implArgs))),
            keccak256(implArgs)
        );
        return at;
    }

    /// @dev `_release`'s send after its gates, in a frame of its own (the stack).
    function _publish(
        OpenFactory f,
        IOpenFactory.TokenKind kind,
        uint64 v,
        string memory name,
        bytes memory code,
        bytes memory implArgs
    ) private returns (address) {
        bytes memory data = abi.encodeCall(f.deployTokenImplementation, (kind, v, 1, code, implArgs, f.chainUid()));
        _requireReleaseGas(name, address(f), data);
        _requireWrapHooks(f, kind, v, code, implArgs);
        return f.deployTokenImplementation(kind, v, 1, code, implArgs, f.chainUid());
    }

    /// @notice T66b §4.5: `kind`'s body modules (`_modules`, with the kind's own constructor arguments `coreArgs`: "" on 0-5,
    ///         `abi.encode(COMPLIANCE_REGISTRY_CODEHASH)` on 8-13), env version 1 of `kind` = `e` with the modules pinned beside its
    ///         libraries, then the release, version 1, its `implArgs` naming the modules (`kindImplArgs`). An env 1 already
    ///         published (an earlier run's, its release not landed) is kept when equal, refused by name when not.
    function _kindRelease(
        OpenFactory f,
        IOpenFactory.TokenKind kind,
        string memory name,
        bytes memory code,
        bytes memory coreArgs,
        IFactoryToken.Env memory e
    ) internal returns (address) {
        string[] memory n = kindModuleNames(uint8(kind));
        address[] memory ms = new address[](n.length);
        for (uint256 i; i < n.length; ++i) {
            ms[i] = _module(n[i], abi.encode(address(f), coreArgs), uint8(kind));
        }
        IFactoryToken.Env memory env = _withModules(e, ms);
        if (f.latestTokenEnvVersion(kind) == 0) {
            f.publishTokenEnv(kind, 1, f.chainUid(), env);
        } else {
            // the Fable review's G-2: env 1 landed in an earlier run whose release did not; an equal env 1 is kept
            require(
                keccak256(abi.encode(f.tokenEnvOf(kind, 1))) == keccak256(abi.encode(env)),
                string.concat(
                    name,
                    ": env 1 published and not the env this run would publish (publish by hand under another env version)"
                )
            );
        }
        return _release(f, kind, name, code, kindImplArgs(uint8(kind), ms, coreArgs, _bothMaxPayees()));
    }

    /// @notice One body module (T66b §4.5): the artifact's init code with `args`, by CREATE2 through the deterministic
    ///         deployer with `DEPLOY_SALT` (the same address on every chain: a module holds no chain value), after its own
    ///         gate (`_requireReleaseGas`, a release of its own); code already there is reused. Its row in the release list:
    ///         class 0 (no factory class), `kind` the token kind (0 for the DEX's D), version 1.
    function _module(string memory artifact, bytes memory args, uint8 kind) internal returns (address at) {
        return _module(artifact, args, 0, kind);
    }

    /// @notice `_module` of a generic class's body module (`PqChatTopics`: class 3, kind 0): its row names the class.
    function _module(string memory artifact, bytes memory args, uint16 cls, uint16 kind) internal returns (address at) {
        bytes memory init = bytes.concat(vm.getCode(artifact), args);
        string memory name = vm.split(artifact, ":")[1];
        at = vm.computeCreate2Address(salt, keccak256(init), CREATE2_FACTORY);
        if (at.code.length == 0) {
            _requireReleaseGas(name, address(0), init);
            (bool ok,) = CREATE2_FACTORY.call(bytes.concat(salt, init));
            require(ok && at.code.length != 0, string.concat(name, ": the CREATE2 of the module failed"));
        }
        _releaseRow(name, cls, kind, 1, at, keccak256(init), keccak256(args));
    }

    /// @notice `e` with `ms` pinned after its libraries (`OpenFactory` refuses a release whose `modules()` it lacks).
    function _withModules(IFactoryToken.Env memory e, address[] memory ms)
        internal
        view
        returns (IFactoryToken.Env memory)
    {
        uint256 k = e.libs.length;
        address[] memory l = new address[](k + ms.length);
        bytes32[] memory h = new bytes32[](l.length);
        for (uint256 i; i < k; ++i) {
            (l[i], h[i]) = (e.libs[i], e.libCodeHashes[i]);
        }
        for (uint256 i; i < ms.length; ++i) {
            (l[k + i], h[k + i]) = (ms[i], ms[i].codehash);
        }
        (e.libs, e.libCodeHashes) = (l, h);
        return e;
    }

    /// @notice Chain-neutral spec §3.1, §3.3 (Fable P1-1): this chain's values, once, the registrar's transaction on the
    ///         factory: `chain_uid` (derived from the RPC's block 0 hash and chain id, `_chainUid`), the notice period, the router, and a reference block (the head's parent and
    ///         its hash as this chain's RPC reports it; `_setup` checked the derived word against `chain-uids.json`), so the transaction is void on a sibling with the same chain id;
    ///         `NO_REF_BLOCK=true` on a chain whose `BLOCKHASH` is not its own block's (a pseudo-blockhash). `forge script`
    ///         without `--broadcast` is the dry run (the same call by `eth_call` against the RPC). On a chain id
    ///         `chain-uids.json` lists more than once (siblings), the run stops after this step until `SIBLINGS_CONFIGURED`
    ///         is set: the operator configures every sibling, each with its own reference, before any other registrar
    ///         transaction on any of them. Then the gate: the factory's `chainUid()` the derived word, its address and the
    ///         registrar's code hash the release list's.
    function _configureChain(OpenFactory f, address registrar) internal {
        uint256 ref = vm.envOr("NO_REF_BLOCK", false) || block.number < 2 ? 0 : block.number - 1;
        // the router's code hash from this build (spec §13.7, Fable 3r3s3t P3-6: `_builtHash` at `_deployGovRouter`)
        f.configureChain(uid, noticePeriod, govRouter, govRouterCodeHash, ref, ref == 0 ? bytes32(0) : blockhash(ref));
        _gate(address(f));
        _releaseRow(
            "OpenFactory",
            0,
            0,
            0,
            address(f),
            keccak256(abi.encodePacked(type(OpenFactory).creationCode, abi.encode(MetaTxLib.pad(registrar)))),
            keccak256(abi.encode(MetaTxLib.pad(registrar)))
        );
        _releaseRow("admin", 0, 0, 0, registrar, bytes32(0), bytes32(0)); // the factory's first admin (round 3r, spec §6)
        if (chainSiblings > 1 && !vm.envOr("SIBLINGS_CONFIGURED", false)) {
            configureOnly = true;
            console.log(
                "chain id shared by siblings (chain-uids.json): configure every one, then SIBLINGS_CONFIGURED=true"
            );
        }
    }

    /// @notice How many `chain-uids.json` rows name this chain id, and whether one of them has this `chain_uid`.
    function _chainUidListed() internal view returns (uint256 n, bool match_) {
        string memory path = "./chain-uids.json";
        if (!vm.exists(path)) return (0, false);
        string memory j = vm.readFile(path);
        for (uint256 i;; ++i) {
            string memory p = string.concat(".chains[", vm.toString(i), "]");
            if (!vm.keyExistsJson(j, p)) break;
            if (vm.parseJsonUint(j, string.concat(p, ".chainId")) != block.chainid) continue;
            ++n;
            if (vm.parseJsonBytes32(j, string.concat(p, ".chainUid")) == uid) match_ = true;
        }
    }

    /// @notice One instance of `implementation` on this chain answers this chain's `chainUid()` (§6.2): its clone code
    ///         (the EIP-1167 proxy with the env the factory appends: its `chain_uid` and router, the release's env)
    ///         etched at a scratch address in this script's EVM only, never sent.
    function _gateInstance(OpenFactory f, address implementation, IFactoryToken.Env memory e) internal {
        bytes memory env = ChainEnvCode.encode(
            IFactoryToken.ChainEnv(
                f.chainUid(), e.registry, f.govRouter(), e.smartKeyAccountImpl, e.hedera, e.deps, e.params
            )
        );
        address probe = address(uint160(uint256(keccak256(abi.encode("scaas.deploy.instance-probe", implementation)))));
        vm.etch(
            probe, abi.encodePacked(hex"363d3d373d3d3d363d73", implementation, hex"5af43d82803e903d91602b57fd5bf3", env)
        );
        _gate(probe);
        vm.etch(probe, "");
    }

    /// @notice The linked libraries' rows (address and code hash).
    function _libRows(address[] memory libs) internal {
        for (uint256 i; i < libs.length; ++i) {
            _releaseRow(string.concat("lib-", vm.toString(libs[i])), 0, 0, 0, libs[i], bytes32(0), bytes32(0));
        }
    }

    /// @notice The catalogue words of a release with the taxed payment (kinds 10 to 13), added to the row `_releaseRow` writes
    ///         next: `taxedEntry`, `minAmtSetter`, `proofSystemIdTax`, and with the pool `taxedPoolEntry`. The Zether kinds'
    ///         ids are those of the verifiers the release's env names (positions 5 and 6: `poolProofSystemIdTax`). The PQZ
    ///         kinds' are the set's (`pqzSet`): `proofSystemIdTaxSplit` a token with sealed openings, the pool's one per hash
    ///         matrix, `poolProofSystemIdTaxMds` and `poolProofSystemIdTaxP2`. Additive: a row without these fields (an older
    ///         list) stays valid; those a listed row has are compared (`_taxFieldsMatch`).
    function _taxFields(OpenFactory f, IOpenFactory.TokenKind kind, string memory name) internal {
        uint8 n = uint8(kind);
        if (n < 10 || n > 13) return;
        string memory k = string.concat("releases.", name);
        vm.serializeString(k, "taxedEntry", "mtxConfidentialPayWithTax");
        vm.serializeString(k, "minAmtSetter", "setConfMinAmt");
        bool pool;
        if (n < 12) {
            address[] memory d = f.tokenEnvOf(kind, f.releaseOf(kind, 1).envVersion).deps;
            vm.serializeBytes32(k, "proofSystemIdTax", IZetherTaxVerifier(d[ENV_ZETHER_TAX]).proofSystemIdTax());
            pool = d.length > ENV_ZETHER_POOL_TAX;
            if (pool) {
                bytes32 id = IZetherTaxVerifier(d[ENV_ZETHER_POOL_TAX]).proofSystemIdTax();
                vm.serializeBytes32(k, "poolProofSystemIdTax", id);
            }
        } else {
            vm.serializeString(k, "pqzSet", PqzSet.NAME);
            vm.serializeBytes32(k, "proofSystemIdTax", PqzSet.PQZL_TAX_ID);
            vm.serializeBytes32(k, "proofSystemIdTaxSplit", PqzSet.PQZL_TAX_SPLIT_ID);
            pool = PqzSet.HAS_POOL;
            if (pool) {
                vm.serializeBytes32(k, "poolProofSystemIdTaxMds", PqzSet.PQZH_POOL_TAX_ID_MDS);
                vm.serializeBytes32(k, "poolProofSystemIdTaxP2", PqzSet.PQZH_POOL_TAX_ID_P2);
            }
        }
        if (pool) vm.serializeString(k, "taxedPoolEntry", "mtxPoolPayWithTax");
    }

    /// @notice One row of the release list (§6.2): `class`, `kind`, `version`, `address`, `codeHash` (the runtime's),
    ///         `initcodeHash`, `implArgsHash`, a taxed release also `_taxFields`; written with `RELEASES_WRITE`, else checked
    ///         against the file when it exists
    ///         and lists `name` (a later chain may add a release the file does not list yet: it is reported).
    function _releaseRow(
        string memory name,
        uint16 cls,
        uint16 kind,
        uint64 version,
        address at,
        bytes32 initHash,
        bytes32 argsHash
    ) internal {
        string memory k = string.concat("releases.", name);
        vm.serializeUint(k, "class", cls);
        vm.serializeUint(k, "kind", kind);
        vm.serializeUint(k, "version", version);
        vm.serializeAddress(k, "address", at);
        vm.serializeBytes32(k, "initcodeHash", initHash);
        vm.serializeBytes32(k, "implArgsHash", argsHash);
        string memory row = vm.serializeBytes32(k, "codeHash", at.codehash);
        releasesJson = vm.serializeString("releases", name, row);
        ++releaseRows;
        if (releasesWrite || bytes(releasesPath).length == 0 || !vm.exists(releasesPath)) return;
        string memory file = _checkBook(vm.readFile(releasesPath), releasesPath);
        string memory p = string.concat(".", name);
        if (!vm.keyExistsJson(file, p)) {
            console.log(string.concat("release list: ", name, " not listed (a release the first chain has not)"));
            return;
        }
        require(
            vm.parseJsonAddress(file, string.concat(p, ".address")) == at,
            string.concat("release list: ", name, " at another address")
        );
        require(
            vm.parseJsonBytes32(file, string.concat(p, ".codeHash")) == at.codehash,
            string.concat("release list: ", name, " with another code hash")
        );
        _taxFieldsMatch(file, name, row);
    }

    /// @dev SAU-0022: a PQZ release's row names its most payees with both auditors, the implementation's own answer, which must be
    ///      the run's value; `ReleaseCaps.s.sol` asks a token of the release after the deploy. Additive too.
    function _capField(IOpenFactory.TokenKind kind, string memory name, address at) internal {
        if (!_isPqzKind(uint8(kind))) return;
        uint256 n = IPqzSecondAuditor(at).secondAuditorBothMaxPayees();
        require(n == _bothMaxPayees(), string.concat(name, ": secondAuditorBothMaxPayees() is not this run's value"));
        vm.serializeUint(string.concat("releases.", name), "secondAuditorBothMaxPayees", n);
        vm.serializeUint("deploy", "second_auditor_both_max_payees", n);
    }

    function _isPqzKind(uint8 n) internal pure returns (bool) {
        return n == 4 || n == 5 || n == 12 || n == 13;
    }

    /// @dev `SECOND_AUDITOR_BOTH_MAX_PAYEES` checked (a test harness names it).
    function _bothMaxPayees() internal view virtual returns (uint256) {
        return secondAuditorBothMaxPayees();
    }

    /// @dev Whether a live release of `kind` has this run's value already.
    function _capReleased(OpenFactory f, IOpenFactory.TokenKind kind) internal view returns (bool) {
        for (uint64 v = f.latestVersion(kind); v != 0; --v) {
            if (
                !f.isTokenDeprecated(kind, v)
                    && IPqzSecondAuditor(f.implementationOf(kind, v)).secondAuditorBothMaxPayees() == _bothMaxPayees()
            ) return true;
        }
        return false;
    }

    /// @dev Each `_taxFields` and `_capField` word the listed row of `name` has is the one of this deploy's `row`.
    function _taxFieldsMatch(string memory file, string memory name, string memory row) internal view {
        string[10] memory fields = [
            "taxedEntry",
            "minAmtSetter",
            "proofSystemIdTax",
            "taxedPoolEntry",
            "poolProofSystemIdTax",
            "pqzSet",
            "proofSystemIdTaxSplit",
            "poolProofSystemIdTaxMds",
            "poolProofSystemIdTaxP2",
            "secondAuditorBothMaxPayees"
        ];
        for (uint256 i; i < fields.length; ++i) {
            string memory at = string.concat(".", name, ".", fields[i]);
            if (!vm.keyExistsJson(file, at)) continue;
            string memory mine = string.concat(".", fields[i]);
            require(
                vm.keyExistsJson(row, mine) && keccak256(vm.parseJson(row, mine)) == keccak256(vm.parseJson(file, at)),
                string.concat("release list: ", name, " with another ", fields[i])
            );
        }
    }

    /// @notice Writes the release list (`RELEASES_WRITE`), after every row, behind this chain's book header (NET-EVM-0013);
    ///         call last in `run()`.
    function _writeReleases() internal {
        if (releasesWrite && releaseRows != 0) _writeBook(uid, releasesPath, releasesJson);
    }

    /// @notice A release environment of this chain's factory (plan 5g-Z2): the registry, the `SmartKeyAccount`
    ///         implementation, Hedera, the deps, each library's current code hash. Chain-neutral releases (plan T71): the
    ///         factory fills its own `chain_uid` and router (`configureChain`), they are not in the env.
    function _env(OpenFactory, address reg, address ska, bool hedera, address[] memory deps, address[] memory libs)
        internal
        view
        returns (IFactoryToken.Env memory e)
    {
        bytes32[] memory h = new bytes32[](libs.length);
        for (uint256 i; i < libs.length; ++i) {
            h[i] = libs[i].codehash;
        }
        e = IFactoryToken.Env(reg, ska, hedera, deps, new bytes32[](0), libs, h);
    }

    /// @notice UA registry generation 1 (accounts.md §1.8, CTR-UA-0022) on every chain, with per-chain enablement (§1.9):
    ///         `webauthn-p256`, `p256`, `ed25519`, `bip340`, `secp256k1`, `schnorr-bn254`, the four group kinds and `msig`
    ///         everywhere;
    ///         `schnorr-bls12381` and `bls12381-minsig` where `UAPrecompileProbe` passes EIP-2537; `bls-bn254-minsig` where
    ///         it passes the bn254 G2 check (no chain-id lock, owner ruling 2026-10-31); `zether-bls12381` with
    ///         EIP-2537 on every chain but Hedera (owner ruling 2026-10-31; `zether-bn254` is in `legacy/ua6/`, UA-6 U10);
    ///         `bls12381-multi` (spec 2026-11-19-bls12381-multi §7, ARCH-POS-0018) where the probe passes EIP-2537, Hedera's profile
    ///         excepted, and the deploy book names its path (`ua_kind_0x0121`): Hedera disabled (owner-confirmed 2026-11-19,
    ///         Q-SW1), any other chain without EIP-2537 refused (no software BLS12-381 path in this round; the owner decides); the PQ
    ///         signing kinds (P6c; unaudited, CTR-UA-0023) on every chain where the kind's cap is at most 75 % of the chain's
    ///         verify budget (`_pqKindFits`; owner rulings 2026-10-31: no chain-id lock; 2026-11-15: 75 % instead of 66 %) —
    ///         the five PQ verify kinds on the chain's precompile or in Solidity (ML-DSA on the cache) by `_pqVerifier` (FP-9);
    ///         `pqz-mlwe` on `PQZ_KEY_VERIFIER` only. Caps: the gen-1 defaults measured in
    ///         `test/ua/UAGas.t.sol` and `test/ua/PqGas.t.sol` (accounts.md §1.15). A disabled kind gets no verifier
    ///         (never "registrable but unusable", CTR-UA-0023). JSON `ua_registry`. **UNAUDITED.**
    /// @notice The PQ signing kinds' deploy rule (CTR-UA-0023; owner ruling 2026-10-31, threshold 66 % -> 75 % by the owner
    ///         2026-11-15): the kind's cap is at most 75 % of the chain's verify budget, integer-exact as
    ///         `cap * 100 <= budget * 75` (12 M: 9.0 M; Hedera 10.5 M: 7,875,000). One rule on every chain, no exception: Hedera's
    ///         budget disables the cached `mldsa87` by itself. The registry's own `cap <= budget` check is separate and unchanged.
    function _pqKindFits(uint64 cap, uint64 budget) internal pure returns (bool) {
        return uint256(cap) * 100 <= uint256(budget) * 75;
    }

    /// @notice MD-5 (owner 2026-11-15, F-5): an ML-DSA kind on the cache is enabled only if every part transaction fits this chain:
    ///         the least working regular gas x 1.05 < 2^24 (EIP-7825) and (regular + state) x 1.05 <= the block gas limit
    ///         (EIP-8037 inclusion, NET-EVM-0006), from `DeployGas` (measured). A deploy-time check of the chain's limit as it is now:
    ///         a later cut under it stops new keys of that kind from being cached (fail closed: no registration, so no funds), the
    ///         chain operator's change, named in the runbook. A part that does not fit: the kind is disabled (no verifier), by name.
    function _cacheFits(uint256 i) internal view returns (bool) {
        uint64[3][3] memory r = DeployGas.regular();
        uint64[3][3] memory st = DeployGas.state();
        uint256 limit = _blockGasLimit();
        for (uint256 p; p < PqUA.mldsaParts([UAKinds.MLDSA44, UAKinds.MLDSA65, UAKinds.MLDSA87][i]); ++p) {
            uint256 reg = r[i][p];
            uint256 total = (reg + st[i][p]) * 105 / 100;
            if (reg * 105 / 100 >= txGasCap || total > limit) {
                console.log(
                    string.concat(
                        "ML-DSA kind ",
                        ["mldsa44", "mldsa65", "mldsa87"][i],
                        " disabled (MD-5): cache part ",
                        vm.toString(p),
                        " asks regular ",
                        vm.toString(reg),
                        " + state ",
                        vm.toString(uint256(st[i][p])),
                        " x 1.05 = ",
                        vm.toString(total),
                        " (2^24 on the regular, block gas limit ",
                        vm.toString(limit),
                        ")"
                    )
                );
                return false;
            }
        }
        return true;
    }

    /// @notice `TX_GAS_CAP` (owner X1): required, no default; a missing or zero value reverts by name.
    function _txGasCapEnv() internal view returns (uint64 cap) {
        cap = uint64(vm.envUint("TX_GAS_CAP"));
        require(cap != 0, "TX_GAS_CAP: the chain's per-transaction gas cap from the deploy book (owner X1)");
    }

    /// @notice The PQ signing kinds of a gen-1 registry (CTR-UA-0023), appended to `k` from `n`: each wherever its cap is at most
    ///         75 % of the chain's verify budget; the five PQ verify kinds' backend by `_pqVerifier` (FP-9), in the kind table's
    ///         order as before (it moves the registry's address): mldsa44, mldsa65, fndsa512, slhdsa128s, fndsa1024, mldsa87.
    ///         The deploy JSON (FP-9, MD-15): each listed PQ verify kind's verifier and path (`precompile <address>`, else
    ///         `cache` for ML-DSA and `solidity` for Falcon; the matrix's `verifiers` group reads them) and the two flags.
    function _pqSigningKinds(UARegistry.KindConfig[] memory k, uint256 n, uint64 budget) internal returns (uint256) {
        uint256[6] memory order = [uint256(0), 1, 3, 5, 4, 2];
        for (uint256 o; o < 6; ++o) {
            uint256 j = order[o];
            if (j == 5) {
                if (_pqKindFits(CAP_SLHDSA128S, budget)) {
                    k[n++] = UARegistry.KindConfig(
                        UAKinds.SLHDSA128S, address(new SlhdsaVerifier{salt: salt}()), CAP_SLHDSA128S, false, 0
                    );
                }
                continue;
            }
            (address v, uint64 cap) = _pqVerifier(j, budget);
            if (v == address(0)) {
                // pq-kind-path KP-3 (owner 2026-12-21, the spec's §10 item 2): the fit rule decided; the JSON records it
                console.log(
                    string.concat(
                        "PQ kind ",
                        _pqName(j),
                        " not installed: cap ",
                        vm.toString(cap),
                        ", budget ",
                        vm.toString(budget)
                    )
                );
                vm.serializeString("deploy", string.concat(_pqName(j), "_path"), "not installed");
                vm.serializeUint("deploy", string.concat(_pqName(j), "_cap"), cap);
                vm.serializeUint("deploy", string.concat(_pqName(j), "_budget"), budget);
                continue;
            }
            k[n++] = UARegistry.KindConfig(_pqKind(j), v, cap, false, 0);
            vm.serializeAddress("deploy", string.concat(_pqName(j), "_verifier"), v);
            address pc = MldsaVerifier(v).PRECOMPILE(); // both wrappers carry the getter
            vm.serializeString(
                "deploy",
                string.concat(_pqName(j), "_path"),
                pc != address(0) ? string.concat("precompile ", vm.toString(pc)) : _pqSoftware(j)
            );
        }
        // pq-kind-path KP-20: which rule decided; on `profile` the two flag fields hold `profile`, never `on` or `off`
        (bool declared,,) = _pqPaths();
        vm.serializeString("deploy", "pq_path_source", declared ? "profile" : "flags");
        vm.serializeString("deploy", "mldsa_precompile", declared ? "profile" : mldsaPrecompile ? "on" : "off");
        vm.serializeString("deploy", "fndsa_precompile", declared ? "profile" : fndsaPrecompile ? "on" : "off");
        return n;
    }

    function _deployUARegistry(address smartKeyAccountImpl, bool isHedera) internal returns (UARegistry reg) {
        _refuseDraftProbe(); // FP-16: before any registry transaction
        _pqPathsGate(); // pq-kind-path KP-2, KP-7, KP-21: before any registry transaction
        require(txGasCap != 0, "TX_GAS_CAP: the chain's per-transaction gas cap from the deploy book (owner X1)");
        (bool bls, bool bnG2) = _precompiles();
        bool pqz = _pqPrecompiles();
        uint64 budget = isHedera ? UA_VERIFY_BUDGET_HEDERA : UA_VERIFY_BUDGET;
        UARegistry.KindConfig[] memory k = new UARegistry.KindConfig[](22);
        uint256 n;
        k[n++] = UARegistry.KindConfig(
            UAKinds.WEBAUTHN_P256, address(new WebAuthnP256Verifier{salt: salt}()), 400_000, false, 0
        );
        k[n++] = UARegistry.KindConfig(UAKinds.P256, address(new P256Verifier{salt: salt}()), 400_000, false, 0);
        k[n++] = UARegistry.KindConfig(UAKinds.ED25519, address(new Ed25519Verifier{salt: salt}()), 210_000, false, 0);
        k[n++] = UARegistry.KindConfig(UAKinds.BIP340, address(new Bip340Verifier{salt: salt}()), 50_000, false, 0);
        k[n++] =
            UARegistry.KindConfig(UAKinds.SECP256K1, address(new Secp256k1Verifier{salt: salt}()), 50_000, false, 0);
        k[n++] = UARegistry.KindConfig(
            UAKinds.SCHNORR_BN254, address(new SchnorrBn254Verifier{salt: salt}()), 50_000, false, 0
        );
        if (bls) {
            k[n++] = UARegistry.KindConfig(
                UAKinds.SCHNORR_BLS12381, address(new SchnorrBls12381Verifier{salt: salt}()), 70_000, false, 0
            );
            k[n++] = UARegistry.KindConfig(
                UAKinds.BLS12381_MINSIG, address(new BlsMinSigBls12381Verifier{salt: salt}()), 200_000, false, 0
            );
        }
        if (bnG2) {
            k[n++] = UARegistry.KindConfig(
                UAKinds.BLS_BN254_MINSIG, address(new BlsMinSigBn254Verifier{salt: salt}()), 345_000, false, 0
            );
        }
        k[n++] = UARegistry.KindConfig(
            UAKinds.MUSIG2_SECP256K1, address(new Musig2Secp256k1Verifier{salt: salt}()), 50_000, false, 0
        );
        k[n++] = UARegistry.KindConfig(
            UAKinds.FROST_SECP256K1, address(new FrostSecp256k1Verifier{salt: salt}()), 50_000, false, 0
        );
        k[n++] = UARegistry.KindConfig(
            UAKinds.MUSIG2_BN254, address(new Musig2Bn254Verifier{salt: salt}()), 50_000, false, 0
        );
        k[n++] =
            UARegistry.KindConfig(UAKinds.FROST_BN254, address(new FrostBn254Verifier{salt: salt}()), 50_000, false, 0);
        if (bls && !isHedera) {
            // ARCH-POS-0018: the probe chooses the path; the EIP-2537 one, the only one built (spec 2026-11-19-bls12381-multi §7)
            k[n++] = UARegistry.KindConfig(
                UAKinds.BLS12381_MULTI,
                address(new BlsMultiBls12381Verifier{salt: salt}()),
                CAP_BLS12381_MULTI,
                false,
                0
            );
        }
        vm.serializeString("deploy", "ua_kind_0x0121", _blsMultiPath(bls, isHedera));
        if (bls && !isHedera) {
            // never on Hedera: no Zether token can exist there (`ZetherLayer`)
            k[n++] = UARegistry.KindConfig(
                UAKinds.ZETHER_BLS12381, address(new ZetherSchnorrBls12381Verifier{salt: salt}()), 70_000, false, 0
            );
        }
        n = _pqSigningKinds(k, n, budget);
        if (pqzKeyVerifier != address(0) && _pqKindFits(CAP_PQZ_MLWE, budget)) {
            require(
                pqzKeyVerifier.code.length != 0 && PqzKeyVerifier(pqzKeyVerifier).PRECOMPILE() == PqzSafety.PQZ
                    && PqzKeyVerifier(pqzKeyVerifier).PROOF_SYSTEM_ID() == PqzSafety.PQZL_ID,
                "PQZ_KEY_VERIFIER: not a PqzKeyVerifier on the PQZ precompile and the set's PQZL id"
            );
            k[n++] = UARegistry.KindConfig(UAKinds.PQZ_MLWE, pqzKeyVerifier, CAP_PQZ_MLWE, false, 0);
        }
        assembly ("memory-safe") {
            mstore(k, n)
        }
        // `UARegistryCoreLib`, `UARegistryAuxLib` (T66b 3.1b), `UARegistryRegLib` (owner 2026-11-19) and `UARegistryPayLib` (owner 2026-12-06) are linked like every library: forge deploys each by CREATE2
        // before the script's first transaction (`create2_library_salt`), so their addresses, and through the code that embeds
        // them the registry's, depend on the sources only. Each one's own transaction is a release like the registry's: the
        // same gate.
        _requireRegistryGas(address(0), isHedera, budget, smartKeyAccountImpl, k);
        reg = new UARegistry{salt: salt}(uid, address(0), isHedera, budget, txGasCap, smartKeyAccountImpl, true, k);
        _checkGen1Kinds(reg, bls, isHedera, pqz);
        _gate(address(reg));
        vm.serializeAddress("deploy", "ua_registry", address(reg));
        if (reg.kindEnabled(UAKinds.PQZ_MLWE)) vm.serializeAddress("deploy", "pqz_key_verifier", pqzKeyVerifier);
        vm.serializeAddress("deploy", "ua_registry_core_lib", address(UARegistryCoreLib));
        vm.serializeAddress("deploy", "ua_registry_aux_lib", address(UARegistryAuxLib));
        vm.serializeAddress("deploy", "ua_registry_reg_lib", address(UARegistryRegLib));
        vm.serializeAddress("deploy", "ua_registry_pay_lib", address(UARegistryPayLib));
        _genBookCommon(reg);
    }

    /// @notice Spec 2026-11-19-registry-verify-only-kinds §9 (F14): the line fields every generation's book carries (generation 1's
    ///         too, so a later deploy can check its walk against them): generation, predecessor, code hash, the four libraries
    ///         with their code hashes, `tx_gas_cap`.
    function _genBookCommon(UARegistry reg) internal {
        vm.serializeUint("deploy", "ua_registry_generation", reg.generation());
        vm.serializeAddress("deploy", "ua_registry_predecessor", reg.predecessor());
        vm.serializeBytes32("deploy", "ua_registry_codehash", address(reg).codehash);
        vm.serializeUint("deploy", "tx_gas_cap", txGasCap);
        string memory l = "ua_registry_libraries";
        address[4] memory a = [
            address(UARegistryCoreLib), address(UARegistryAuxLib), address(UARegistryRegLib), address(UARegistryPayLib)
        ];
        string[4] memory n = ["UARegistryCoreLib", "UARegistryAuxLib", "UARegistryRegLib", "UARegistryPayLib"];
        string memory o;
        for (uint256 i; i < 4; ++i) {
            vm.serializeAddress(n[i], "address", a[i]);
            o = vm.serializeString(l, n[i], vm.serializeBytes32(n[i], "codehash", a[i].codehash));
        }
        vm.serializeString("deploy", l, o);
    }

    /// @notice A book field `path` as a number, `dflt` when absent.
    function _bookUint(string memory book, string memory path, uint256 dflt) internal view returns (uint256) {
        return vm.keyExistsJson(book, path) ? vm.parseJsonUint(book, path) : dflt;
    }

    /// @notice The owner's confirmation of refusal `name`, recorded in the book with its reason (`owner_override_<name>`, W5, M9).
    function _ownerOverride(string memory book, string memory name) internal view returns (bool) {
        string memory p = string.concat(".owner_override_", name);
        return vm.keyExistsJson(book, p) && bytes(vm.parseJsonString(book, p)).length != 0;
    }

    /// @notice The later-generation mode (spec 2026-11-19-registry-verify-only-kinds §9, CTR-UA-0064; owner W5, M9, M10 d, X1): generation
    ///         n + 1 over the book's registry `ua_registry` (generation n). Before anything is sent, each refused by name:
    ///         `GEN_NOT_LATEST` (the book's `ua_registry_latest` is another registry; only with the owner's override), `GEN_DEPTH`
    ///         (n + 1 over `MAX_GENERATION`), `GEN_WALK_MISMATCH <g>` (the walk from the predecessor to generation 1 against the
    ///         book: every address, code hash and generation, `ua_registry_line[g - 1]` for the generations below n, and the
    ///         libraries' code hashes), `GEN_TX_CAP_UNKNOWN` (no `tx_gas_cap` in the book: `script/tx_gas_cap.py` writes it) and
    ///         `GEN_TX_CAP_MISMATCH` (`TX_GAS_CAP` other than the book's), then the kinds of `_genKinds`. Carries `msig` in full
    ///         and `0x0142` where a predecessor enables it; every Falcon and ML-DSA kind a predecessor holds is forwarded to its
    ///         holder (the registry's walk), also where the chain has an eligible own backend: no kind is carried verify-only
    ///         this round, Falcon included (fndsa-precompile FP-16), and a book with `gen_verify_only` entries is refused
    ///         first (`VERIFY_ONLY_UNAVAILABLE`). A kind no predecessor enables (an ordinary later-generation kind) is not built
    ///         in this mode. **UNAUDITED.**
    function _deployUARegistryGen(string memory book, address ska) internal returns (UARegistry reg) {
        // FP-16 (owner 2026-12-08): the verify-only carry is refused this round, where the book is read, before any registry
        // transaction (deploy.sh evm runs no chain step with UA_GEN_BOOK, so nothing was sent before it); the remedy: remove the entries
        require(
            !vm.keyExistsJson(book, ".gen_verify_only[0]"),
            "VERIFY_ONLY_UNAVAILABLE: the book lists gen_verify_only entries; no kind is carried verify-only this round (fndsa-precompile FP-16): remove the entries"
        );
        UARegistry pred = UARegistry(vm.parseJsonAddress(book, ".ua_registry"));
        address latest = vm.keyExistsJson(book, ".ua_registry_latest")
            ? vm.parseJsonAddress(book, ".ua_registry_latest")
            : address(pred);
        // Task 21 review P2-2: a book of the next generation already written (`<key>-ua-gen<n + 1>.json`) means the line has
        // moved past this predecessor: a deploy over it would be a sibling
        require(
            !_newerGenBook(_bookUint(book, ".ua_registry_generation", 1) + 1) || _ownerOverride(book, "GEN_NOT_LATEST"),
            "GEN_NOT_LATEST: a book of the next generation exists, the predecessor is not the line's latest"
        );
        require(
            latest == address(pred) || _ownerOverride(book, "GEN_NOT_LATEST"),
            string.concat(
                "GEN_NOT_LATEST: the predecessor ",
                vm.toString(address(pred)),
                " is not the book's latest ",
                vm.toString(latest)
            )
        );
        uint256 g = _bookUint(book, ".ua_registry_generation", 1) + 1;
        require(
            g <= MAX_GEN,
            string.concat("GEN_DEPTH: generation ", vm.toString(g), " over MAX_GENERATION ", vm.toString(MAX_GEN))
        );
        _walkCheck(book, address(pred), g - 1);
        uint64 cap = uint64(_bookUint(book, ".tx_gas_cap", 0));
        require(cap != 0, "GEN_TX_CAP_UNKNOWN: no tx_gas_cap in the book (script/tx_gas_cap.py, owner X1)");
        require(
            txGasCap == 0 || txGasCap == cap,
            string.concat(
                "GEN_TX_CAP_MISMATCH: TX_GAS_CAP ", vm.toString(txGasCap), ", the book's ", vm.toString(uint256(cap))
            )
        );
        txGasCap = cap;
        bool hedera = pred.hederaNative();
        uint64 budget = hedera ? UA_VERIFY_BUDGET_HEDERA : UA_VERIFY_BUDGET;
        UARegistry.KindConfig[] memory k = _genKinds(book, pred);
        _requireRegistryGas(address(pred), hedera, budget, ska, k);
        reg = new UARegistry{salt: salt}(uid, address(pred), hedera, budget, cap, ska, true, k);
        require(reg.generation() == g, "gen registry: not the generation the book gives");
        _gate(address(reg));
        vm.serializeAddress("deploy", "ua_registry", address(reg));
        vm.serializeString("deploy", "ua_registry_walk_check", string.concat("ok: generations 1-", vm.toString(g - 1)));
        vm.serializeBool("deploy", "gen_pqz", reg.kindEnabled(UAKinds.PQZ_MLWE));
        vm.serializeString("deploy", "owner_overrides", _overridesUsed(book));
        _genBookCommon(reg);
    }

    /// @notice The owner's overrides this deploy used, with their reasons (W5, M9): an object keyed by the refusal's name.
    function _overridesUsed(string memory book) internal returns (string memory ov) {
        ov = "{}";
        string[2] memory names = ["GEN_NOT_LATEST", "GEN_PQZ_OMITTED"];
        for (uint256 i; i < 2; ++i) {
            if (!_ownerOverride(book, names[i])) continue;
            string memory why = vm.parseJsonString(book, string.concat(".owner_override_", names[i]));
            ov = vm.serializeString("owner_overrides", names[i], why);
        }
    }

    uint256 internal constant MAX_GEN = 16; // `UARegistry.MAX_GENERATION`

    /// @notice Whether this chain's book of generation `g` exists (`deployments/<key>-ua-gen<g>.json`, `DeployUAGen.s.sol`).
    function _newerGenBook(uint256 g) internal view virtual returns (bool) {
        return vm.exists(_bookPath(uid, string.concat("-ua-gen", vm.toString(g), ".json")));
    }

    /// @notice W5: the walk from `p` (generation `n`) to generation 1 against the book, else `GEN_WALK_MISMATCH <g>`.
    function _walkCheck(string memory book, address p, uint256 n) internal view {
        for (uint256 g = n; g != 0; --g) {
            string memory at = g == n ? "." : string.concat(".ua_registry_line.gen", vm.toString(g), ".");
            string memory a = string.concat(at, g == n ? "ua_registry" : "registry");
            string memory h = string.concat(at, g == n ? "ua_registry_codehash" : "codehash");
            string memory err = string.concat("GEN_WALK_MISMATCH ", vm.toString(g));
            require(vm.keyExistsJson(book, a) && vm.keyExistsJson(book, h), string.concat(err, ": not in the book"));
            require(
                p.code.length != 0 && p == vm.parseJsonAddress(book, a) && p.codehash == vm.parseJsonBytes32(book, h)
                    && UARegistry(p).generation() == g,
                string.concat(err, ": address, code hash or generation differs from the book")
            );
            p = UARegistry(p).predecessor();
        }
        require(p == address(0), "GEN_WALK_MISMATCH 1: generation 1 has a predecessor");
        if (!vm.keyExistsJson(book, ".ua_registry_libraries")) return;
        string[4] memory names = ["UARegistryCoreLib", "UARegistryAuxLib", "UARegistryRegLib", "UARegistryPayLib"];
        for (uint256 i; i < 4; ++i) {
            string memory q = string.concat(".ua_registry_libraries.", names[i]);
            if (!vm.keyExistsJson(book, q)) continue;
            address l = vm.parseJsonAddress(book, string.concat(q, ".address"));
            require(
                l.code.length != 0 && l.codehash == vm.parseJsonBytes32(book, string.concat(q, ".codehash")),
                string.concat("GEN_WALK_MISMATCH ", vm.toString(n), ": library ", names[i])
            );
        }
    }

    /// @notice The kinds of generation `g` over `pred`: `0x0142` with the home's `pqz-mlwe` verifier and cap wherever a
    ///         predecessor enables it (M9; leaving it out, `gen_pqz: false`, is `GEN_PQZ_OMITTED` unless the owner's override).
    ///         No verify-only kind (FP-16): the book's `verify_only` field stays, empty.
    function _genKinds(string memory book, UARegistry pred) internal returns (UARegistry.KindConfig[] memory k) {
        k = new UARegistry.KindConfig[](1);
        uint256 n;
        address ph = pred.kindHome(UAKinds.PQZ_MLWE);
        if (ph != address(0)) {
            if (!vm.keyExistsJson(book, ".gen_pqz") || vm.parseJsonBool(book, ".gen_pqz")) {
                address v = UARegistry(ph).verifierOf(UAKinds.PQZ_MLWE);
                require(
                    v.code.length != 0 && PqzKeyVerifier(v).PRECOMPILE() == PqzSafety.PQZ
                        && PqzKeyVerifier(v).PROOF_SYSTEM_ID() == PqzSafety.PQZL_ID,
                    "gen registry: the home's pqz-mlwe verifier is not a PqzKeyVerifier on the PQZ precompile"
                );
                k[n++] =
                    UARegistry.KindConfig(UAKinds.PQZ_MLWE, v, UARegistry(ph).verifyCap(UAKinds.PQZ_MLWE), false, 0);
                vm.serializeBytes32("deploy", "pqz_key_verifier_codehash", v.codehash);
            } else {
                require(
                    _ownerOverride(book, "GEN_PQZ_OMITTED"),
                    "GEN_PQZ_OMITTED: a predecessor enables 0x0142; leaving it out needs the owner's override in the book (M9)"
                );
            }
        }
        vm.serializeString("deploy", "verify_only", "{}"); // deploybook.py GEN_FIELDS: none this round (FP-16)
        assembly ("memory-safe") {
            mstore(k, n)
        }
    }

    /// @notice `bls12381-multi`'s line in the deploy book (spec 2026-11-19-bls12381-multi §7, §10; ARCH-POS-0018): its path where the
    ///         probe passes, else why the chain has none: on Hedera disabled by the owner's confirmation for that kind and chain
    ///         (2026-11-19, Q-SW1); anywhere else refused, the software BLS12-381 path not being built, a case for the owner.
    function _blsMultiPath(bool bls, bool isHedera) internal pure returns (string memory) {
        if (isHedera) return "disabled: Hedera, owner-confirmed 2026-11-19 (Q-SW1, ARCH-POS-18)";
        if (bls) return "precompile: EIP-2537";
        return "refused: no EIP-2537 and no software BLS12-381 path built (ARCH-POS-18): a case for the owner";
    }

    /// @notice The gates of the registry's release and of its three libraries', each its own transaction (CREATE2 of the
    ///         registry's init code with these arguments; each library's creation code).
    function _requireRegistryGas(
        address pred,
        bool isHedera,
        uint64 budget,
        address ska,
        UARegistry.KindConfig[] memory k
    ) internal {
        _requireReleaseGas(
            "UARegistry",
            address(0),
            abi.encodePacked(
                type(UARegistry).creationCode, abi.encode(uid, pred, isHedera, budget, txGasCap, ska, true, k)
            )
        );
        _requireReleaseGas("UARegistryCoreLib", address(0), vm.getCode("UARegistryCoreLib.sol:UARegistryCoreLib"));
        _requireReleaseGas("UARegistryAuxLib", address(0), vm.getCode("UARegistryAuxLib.sol:UARegistryAuxLib"));
        _requireReleaseGas("UARegistryRegLib", address(0), vm.getCode("UARegistryRegLib.sol:UARegistryRegLib"));
        _requireReleaseGas("UARegistryPayLib", address(0), vm.getCode("UARegistryPayLib.sol:UARegistryPayLib"));
    }

    /// @notice The gen-1 kind gate (U8S-D9, owner ruling 2026-10-31, option (a)): every gen-1 deploy carries every kind the
    ///         chain can run, so when the probe passes EIP-2537 (`bls`) the gen-1 registry `reg` must enable
    ///         `schnorr-bls12381` 0x0105, `bls12381-minsig` 0x0106 and, except on Hedera (no Zether token can exist there,
    ///         `ZetherLayer`; `bls12381-multi` disabled there, owner-confirmed 2026-11-19), `zether-bls12381` 0x0141 and
    ///         `bls12381-multi` 0x0121; otherwise the deploy reverts before anything is sent. No
    ///         `UARegistry` change. A probe that fails (the RPC refuses the call) requires nothing (`_precompiles`).
    ///         Owner 2026-11-15: the same for the chain's `PQZ` precompile (`_pqPrecompiles`): `pqz` (the `PQZ` self-test
    ///         answers) requires `pqz-mlwe` 0x0142. The five PQ verify kinds' backend is `_pqVerifier`'s (FP-9).
    function _checkGen1Kinds(IUARegistry reg, bool bls, bool isHedera, bool pqz) internal view {
        require(reg.generation() == 1, "gen-1 registry: not generation 1");
        require(
            !pqz || reg.kindEnabled(UAKinds.PQZ_MLWE),
            "gen-1 registry: PQ precompile kind 0x0142 the probe passes is missing (PQZ_KEY_VERIFIER: deploy.sh evm's pq-verifiers step)"
        );
        if (!bls) return;
        uint16[4] memory need =
            [UAKinds.SCHNORR_BLS12381, UAKinds.BLS12381_MINSIG, UAKinds.ZETHER_BLS12381, UAKinds.BLS12381_MULTI];
        for (uint256 i; i < (isHedera ? 2 : 4); ++i) {
            require(
                reg.kindEnabled(need[i]),
                string.concat(
                    "gen-1 registry: EIP-2537 kind ",
                    vm.toString(abi.encodePacked(need[i])),
                    " the probe passes is missing"
                )
            );
        }
    }

    /// @notice The `pq_kat.json` EIP-8355 probe inputs of ML-DSA kind `i` (0, 1, 2 = 44, 65, 87): valid ⇒ the word 1, flipped ⇒ 0.
    function _mldsaProbe(uint256 i) internal view returns (bytes memory valid, bytes memory invalid) {
        string memory kat = vm.readFile("../vectors/ua/pq_kat.json");
        string memory k = string.concat(".kinds.mldsa", ["44", "65", "87"][i]);
        valid = vm.parseJsonBytes(kat, string.concat(k, ".eip8355_probe_valid"));
        invalid = vm.parseJsonBytes(kat, string.concat(k, ".eip8355_probe_invalid"));
    }

    /// @notice The chain's own `PQZ` self-test (`PqPrecompileProbe`), by `eth_call` with no `to` as `_precompiles`; a call
    ///         that fails or answers no 32 bytes: false (anvil), so nothing is required (`_checkGen1Kinds`). The ML-DSA part of
    ///         this probe is in `legacy/fndsa-precompile/` (FP-9: the chain profile decides each PQ verify kind). Tests
    ///         override it.
    function _pqPrecompiles() internal virtual returns (bool pqz) {
        // gas 2^24: EIP-7825's cap, which Nethermind applies to eth_call too (F-7)
        try vm.rpc(
            "eth_call",
            string.concat(
                '[{"data":"', vm.toString(type(PqPrecompileProbe).creationCode), '","gas":"0x1000000"},"latest"]'
            )
        ) returns (
            bytes memory o
        ) {
            if (o.length == 32) pqz = abi.decode(o, (bool));
        } catch {}
    }

    /// @notice The chain's own verdict on its pairing precompiles (`UAPrecompileProbe`), asked through `eth_call` with
    ///         no `to` — the node's precompiles, not forge's. An RPC that refuses the call disables both kind sets (fail
    ///         closed). Tests override it with a local probe.
    function _precompiles() internal virtual returns (bool bls12381, bool bn254G2) {
        string memory params =
            string.concat('[{"data":"', vm.toString(type(UAPrecompileProbe).creationCode), '"},"latest"]');
        try vm.rpc("eth_call", params) returns (bytes memory out) {
            if (out.length == 64) (bls12381, bn254G2) = abi.decode(out, (bool, bool));
        } catch {}
    }

    /// @notice The link closure of a Zether token (task 6): `WrappedLib` and `ZetherWrappedLib` only in `WRAPPED_ZETHER`;
    ///         `ZetherPoolLib`, linked by modules A and O (its init and its bodies), and `PoseidonBls`, linked by
    ///         `ZetherPoolLib` (Task 17), and `ZetherPoolSpendLib`, linked by module O (the split by flow, controller call
    ///         32), in both; `FaceLedgerLib` (the face's ledger bodies) and `ZetherAuditorLib` (the auditor list, ABS-0003;
    ///         the face's), in both; the second auditor's two libraries, the face's and modules Z's and O's, and the verifier
    ///         each links (SAU-0030), in both.
    function _zetherLibs(bool underlying) internal view returns (address[] memory l) {
        l = new address[](underlying ? 16 : 14);
        (l[0], l[1], l[2], l[3], l[4]) =
        (
            address(GovernanceLib),
            address(HederaLib),
            address(MtxPipelineLib),
            address(RoleHolderLevelLib),
            address(ZetherLib)
        );
        (l[5], l[6], l[7]) = (address(ZetherPoolLib), address(PoseidonBls), address(ZetherPoolSpendLib));
        (l[8], l[9]) = (address(FaceLedgerLib), address(ZetherAuditorLib));
        (l[10], l[11]) = (address(ZetherSecondAuditorLib), address(ZetherSecondAuditorVerifier));
        (l[12], l[13]) = (address(ZetherPoolSecondAuditorLib), address(ZetherPoolSecondAuditorVerifier));
        if (underlying) (l[14], l[15]) = (address(WrappedLib), address(ZetherWrappedLib));
    }

    /// @notice The closure of kinds 10 and 11: the base kind's, `RegulatedLib`, `ConfTaxLib`, `ZetherTaxLib` (ZTX-0025; the
    ///         face's and module Z's link reference; it links `ZetherLib`) and `ZetherPoolTaxLib` (CTR-ZTH-0094; module
    ///         O's; it links `ZetherLib`, `ConfTaxLib`, `PoseidonBls`), then the second auditor's two taxed libraries and the pool
    ///         one's verifier (SAU-0030).
    function _zetherRegulatedLibs(bool underlying) internal view returns (address[] memory l) {
        address[] memory r = withRegulatedLib(_zetherLibs(underlying));
        l = new address[](r.length + 6);
        for (uint256 i; i < r.length; ++i) {
            l[i] = r[i];
        }
        (l[r.length], l[r.length + 1], l[r.length + 2]) =
        (address(ConfTaxLib), address(ZetherTaxLib), address(ZetherPoolTaxLib));
        (l[r.length + 3], l[r.length + 4], l[r.length + 5]) =
        (
            address(ZetherSecondAuditorTaxLib),
            address(ZetherPoolSecondAuditorTaxLib),
            address(ZetherPoolSecondAuditorTaxVerifier)
        );
    }

    /// @notice Any chain but Hedera (CTR-ZTH-0052; `_deployTokenFactory` requires the EIP-2537 probe first, and a chain
    ///         without EIP-2537 would revert at the inner-product verifier): `ZetherStatements`,
    ///         `ZetherDisclosure`, the BLS12-381 inner-product verifier (the generators, ~14 M gas) and the transfer and
    ///         burn verifiers on it (classical Zether is BLS12-381 only, CTR-ZTH-0032; the bn254 steps are in
    ///         `legacy/ua6/`); when the deployer is the registrar, an env of `NORMAL_ZETHER` and `WRAPPED_ZETHER`
    ///         (version 1; `deps` = transfer, burn, inner-product verifier, disclosure, CTR-ZTH-0020) and the two releases
    ///         on it, then the kinds enabled, then the regulated Zether releases 10, 11 (`_deployZetherRegulated`, plan
    ///         T30). JSON `zether_registry` (= `ua_registry`), `zether_statements`,
    ///         `zether_disclosure`, `zether_{inner_product_,,burn_}verifier_bls12381`,
    ///         `implementation_{normal,wrapped}_zether_bls12381`. **UNAUDITED.** The
    ///         implementations exceed EIP-170 and the BLS inner-product verifier takes ~14 M gas: anvil
    ///         `--code-size-limit 65536`, forge script `--disable-code-size-limit` (deploy.sh passes it; each transaction's
    ///         gas limit is explicit, NET-EVM-0011; docs/networks/evm.md). Each release is checked against `CHAIN_CODE_LIMIT` first (`_checkCodeFits`).
    function _deployZether(OpenFactory f, bool register, address smartKeyAccountImpl, address reg) internal {
        _checkPoolGasFit();
        address dis = address(new ZetherDisclosure{salt: salt}());
        IZetherInnerProductVerifier ip = new ZetherInnerProductVerifierBls12381{salt: salt}();
        address tv = address(new ZetherTransferVerifierBls12381{salt: salt}(ip));
        address bv = address(new ZetherBurnVerifierBls12381{salt: salt}(ip));
        vm.serializeAddress("deploy", "zether_inner_product_verifier_bls12381", address(ip));
        vm.serializeAddress("deploy", "zether_verifier_bls12381", tv);
        vm.serializeAddress("deploy", "zether_burn_verifier_bls12381", bv);
        address pool = _poolVerifierSet();
        _checkPoolRelease(IZetherPoolVerifier(pool));
        vm.serializeAddress("deploy", "zether_pool_verifier_set", pool);
        if (register) {
            address[] memory deps = new address[](5);
            (deps[0], deps[1], deps[2], deps[3], deps[4]) = (tv, bv, address(ip), dis, pool);
            _zetherReleases(f, reg, smartKeyAccountImpl, deps);
            f.setTokenKindEnabled(IOpenFactory.TokenKind.NORMAL_ZETHER, true, f.chainUid());
            f.setTokenKindEnabled(IOpenFactory.TokenKind.WRAPPED_ZETHER, true, f.chainUid());
            _deployZetherRegulated(f, reg, smartKeyAccountImpl, _taxedDeps(deps, ip));
        }
        vm.serializeAddress("deploy", "zether_disclosure", dis);
        vm.serializeAddress("deploy", "zether_registry", reg); // = ua_registry
        vm.serializeAddress("deploy", "zether_statements", zetherStatements);
    }

    /// @notice ZTX-0025: the seven dependencies of a taxed release of kinds 10 and 11 with the pool, over the base kinds'
    ///         five: position 5 the balance's taxed verifier, on its own inner-product verifier (which derives and stores 128
    ///         more generators, one transaction of its own) over the built `ip`, position 6 the pool's taxed verifier on the
    ///         same one. JSON `zether_tax_{inner_product_,}verifier_bls12381`, `zether_pool_tax_verifier`.
    function _taxedDeps(address[] memory base, IZetherInnerProductVerifier ip) internal returns (address[] memory d) {
        ZetherTaxInnerProductVerifierBls12381 taxIp = new ZetherTaxInnerProductVerifierBls12381{salt: salt}(ip);
        d = new address[](7);
        (d[0], d[1], d[2], d[3], d[4]) = (base[0], base[1], base[2], base[3], base[4]);
        d[5] = address(new ZetherTaxVerifierBls12381{salt: salt}(taxIp));
        vm.serializeAddress("deploy", "zether_tax_inner_product_verifier_bls12381", address(taxIp));
        d[6] = address(new ZetherPoolTaxVerifier{salt: salt}(taxIp));
        vm.serializeAddress("deploy", "zether_tax_verifier_bls12381", d[5]);
        vm.serializeAddress("deploy", "zether_pool_tax_verifier", d[6]);
    }

    /// @notice ZAP-0009: the sha256 of the pool release's final transcript (`POOL_TRANSCRIPT_SHA256`, the committed
    ///         extraction `smartcontracts/vectors/zether-pool/srs/eip4844-2p15.json`), the deploy's own pin.
    bytes32 internal constant POOL_RELEASE_TRANSCRIPT =
        0xfcb5f57e7053176200fda87835cd635b218f7c2753aa7f36ae1a7dfa3cb57706;

    /// @notice ZAP-0009's release key digests, `circuitId` 0..18, 32 bytes each: the deploy's own pins, equal to the
    ///         committed release rows (`keys-release.json`, checked against the transcript by `zether-pool-setup keys
    ///         --check`; `ZetherDeploy.t.sol` compares them).
    bytes internal constant POOL_RELEASE_KEY_DIGESTS =
        hex"aea904caca5bc1a5f2084a9e2f5387a205f01d03ca3175ecfabd6214fe827962a39e2de6896e8bac40a3dc5743a7fa9e6bbd8b36a1869117a51c490ce749e330ed31b9f1e19582b3698e588b322cb89de89c1fb00eac06c6f289b50398a054aca795a0f31c9a05046d8cbfc2221a36ffa6a594ef8375a757fef1316b175ba10806bb68c48409ccb53afd76cd85b56d9d9e38e12025136362b297eb98a1ee0ec168e13769532a3b0354df24b4a58beeb59a19a96560db9d6407973ec19a6612809b2303abbb5903efb651aa8ca2cf493bc7d0e2b0705db9067de2e793a31d1b31c2357a499d8a9bc40b99416194b6468bf767ed08a0d8c867f7c43df938411c1f7bb2e92e9412f9fbe0f5fa3b552d45c69a72e1357abd306f7676ad4ee890dfe24c9ba5ec278b3dbe4b9f0c6d1709ab15c2edf4f4c8dc625ade028aa03e340818f3abc3f8691d6938077d47217d39fec78276a6cdbd56a2f04909a2d73daca6c822e9556aa4d8ae9c7d8466b803b77475c90fdd6792646c96f15ef59b1b480dbd34666fed37d317cff2f22db8afff068394cc539e3f901d55bc33289350fac6cdcea9fab13657ad036032636f7924701174286edef0c0fec6583999111d1d2518d3b77c53ade5e2566ffc59c7fa2033ed3522ce7e4a5fef3d476f584d91dddbbcf484677abfca77d2161059d9db76e08d0d646660c9be988ee60c643bf15604551558496143f1c03a94d1d142e13c15aa30c4157458d607dea89556a24c86150c97e5d6ee5fe84155d27c39478dae3270de5e23ab47c575748aad3c975761e6a102e02fd315b05cf8e9840b4e284932e18dabde83048579a55d305aef16f609b8";

    /// @notice The pool verifier set (zether-pool L2 Task 31; ZAP-0009, ZAP-0080), `deps[ENV_ZETHER_POOL]` of the four Zether
    ///         kinds: `ZetherPoolVerifier` by CREATE2 with `DEPLOY_SALT`, forge linking its key libraries
    ///         (`ZetherPoolKeys`, `ZetherPoolKeysPart0..2`). Tests put a test-key set here.
    function _poolVerifierSet() internal virtual returns (address) {
        return address(new ZetherPoolVerifier{salt: salt}());
    }

    /// @notice ZAP-0009's deploy-side refusal, before any env names the set: the set's transcript is the release's
    ///         (`POOL_RELEASE_TRANSCRIPT`) and, per `circuitId` 0..18, `sha256` of the key bytes it serves and its pinned
    ///         `POOL_KEY_DIGESTS` both equal the deploy's pin (`POOL_RELEASE_KEY_DIGESTS`), else `PoolKeyDigest(circuitId)`. A set whose keys agree
    ///         with its own pins but are not the release's (a whole test-key set) is refused here; the token's creation
    ///         checks only the set's own pins.
    function _checkPoolRelease(IZetherPoolVerifier set) internal view {
        require(
            set.POOL_TRANSCRIPT_SHA256() == POOL_RELEASE_TRANSCRIPT,
            "pool verifier set: POOL_TRANSCRIPT_SHA256 is not the release's (ZAP-0009)"
        );
        bytes memory pins = POOL_RELEASE_KEY_DIGESTS;
        for (uint8 c; c < 19; ++c) {
            bytes32 pin;
            assembly ("memory-safe") {
                pin := mload(add(add(pins, 32), mul(c, 32)))
            }
            if (_keyDigestOf(set, c) != pin || set.POOL_KEY_DIGESTS(c) != pin) revert IZetherPool.PoolKeyDigest(c);
        }
    }

    /// @notice `sha256(set.keyBytes(c))` in one buffer above the free pointer, never kept: the deploy's frame holds every
    ///         release's bytes already and the test EVM caps memory (forge `memory_limit`).
    function _keyDigestOf(IZetherPoolVerifier set, uint8 c) private view returns (bytes32 d) {
        bytes4 sel = IZetherPoolVerifier.keyBytes.selector;
        bool ok;
        assembly ("memory-safe") {
            let p := mload(0x40)
            mstore(p, sel)
            mstore(add(p, 4), c)
            ok := staticcall(gas(), set, p, 36, 0, 0)
            let n := returndatasize()
            if and(ok, gt(n, 63)) {
                returndatacopy(p, 0, n)
                let len := mload(add(p, 32))
                ok := and(eq(mload(p), 32), iszero(gt(add(len, 64), n)))
                if ok { ok := staticcall(gas(), 2, add(p, 64), len, 0, 32) }
                d := mload(0)
            }
        }
        if (!ok) revert IZetherPool.PoolKeyDigest(c);
    }

    /// @notice The pool's rows of the fit check (zether-pool L2 Task 32's measured rows): the token's creation with the
    ///         property and the largest entry measured (a taxed payment of kinds 10 and 11 with a second auditor, on circuit
    ///         15, class T2 with a maximum rate, a hidden fee and both envelopes; every release of these kinds has the entry and
    ///         the payer names the second auditor, no setting of the token; `ZetherDeploy.t.sol` checks it is the largest pool
    ///         row of the table).
    function _poolGasFitRows() internal pure returns (string[] memory r) {
        r = new string[](2);
        (r[0], r[1]) =
        ("zether_createToken_fresh_pool", "zether_mtxPoolPayWithTaxSecondAuditor_fresh_c15_t2_bounds_d_ref2");
    }

    /// @notice `_checkGasRowsFit` of `_poolGasFitRows` over `test/vectors/sdk_gas/ZetherToken.json`, before anything of the
    ///         Zether stack is sent; the table's text is dropped after (the free pointer restored: the deploy's frame is
    ///         near forge's memory limit).
    function _checkPoolGasFit() internal view {
        uint256 fmp = _freePointer();
        _checkGasRowsFit(
            vm.readFile(string.concat(vm.projectRoot(), "/test/vectors/sdk_gas/ZetherToken.json")), _poolGasFitRows()
        );
        _restoreFreePointer(fmp);
    }

    /// @notice The free memory pointer, for `_restoreFreePointer` after a step whose allocations nothing later reads.
    function _freePointer() internal pure returns (uint256 p) {
        assembly ("memory-safe") {
            p := mload(0x40)
        }
    }

    /// @notice Drops every allocation since `_freePointer` returned `p`: the caller holds no reference into them.
    function _restoreFreePointer(uint256 p) internal pure {
        assembly ("memory-safe") {
            mstore(0x40, p)
        }
    }

    /// @notice ZAP-0080's fit check (Codex B-21) on the whole transaction (review S-4): each named row of the SDK gas
    ///         table `table` (`<row>_regular`, `<row>_state`, `<row>_calldata` the call's bytes, as `test/vectors/sdk_gas/`
    ///         holds them) fits this chain: its transaction gas, regular + the intrinsic 15,000 + the calldata at the floor
    ///         (64 a byte, never below the standard 4 / 16 a byte), <= `txGasCap` (EIP-7825), and that + state <= the block
    ///         gas limit (EIP-8037); a row that does not fit, or is missing a part, is refused by name before anything is
    ///         sent.
    function _checkGasRowsFit(string memory table, string[] memory rows) internal view {
        uint256 block_ = _blockGasLimit();
        for (uint256 i; i < rows.length; ++i) {
            string memory r = string.concat(".", rows[i], "_regular");
            string memory s = string.concat(".", rows[i], "_state");
            string memory c = string.concat(".", rows[i], "_calldata");
            if (!vm.keyExistsJson(table, r) || !vm.keyExistsJson(table, s) || !vm.keyExistsJson(table, c)) {
                revert(string.concat("gas row ", rows[i], ": missing (sdk_gas)"));
            }
            (uint256 regular, uint256 state) = (vm.parseJsonUint(table, r), vm.parseJsonUint(table, s));
            uint256 overhead = 15_000 + 64 * vm.parseJsonUint(table, c);
            uint256 txGas = regular + overhead;
            if (txGas > txGasCap || txGas + state > block_) {
                revert(
                    string.concat(
                        string.concat(
                            "gas row ",
                            rows[i],
                            ": transaction ",
                            vm.toString(txGas),
                            " (regular ",
                            vm.toString(regular),
                            " + intrinsic and calldata ",
                            vm.toString(overhead),
                            ")"
                        ),
                        " + state ",
                        vm.toString(state),
                        " does not fit TX_GAS_CAP ",
                        vm.toString(txGasCap),
                        " / block gas limit ",
                        vm.toString(block_)
                    )
                );
            }
        }
    }

    /// @notice `_deployZether`'s two releases (`NORMAL_ZETHER`, `WRAPPED_ZETHER`) on `deps`, each with its body modules.
    function _zetherReleases(OpenFactory f, address reg, address smartKeyAccountImpl, address[] memory deps) internal {
        address none = _kindRelease(
            f,
            IOpenFactory.TokenKind.NORMAL_ZETHER,
            "NormalZetherToken",
            type(NormalZetherToken).creationCode,
            "",
            _env(f, reg, smartKeyAccountImpl, false, deps, _zetherLibs(false))
        );
        address und = _kindRelease(
            f,
            IOpenFactory.TokenKind.WRAPPED_ZETHER,
            "WrappedZetherToken",
            type(WrappedZetherToken).creationCode,
            "",
            _env(f, reg, smartKeyAccountImpl, false, deps, _zetherLibs(true))
        );
        vm.serializeAddress("deploy", "implementation_normal_zether_bls12381", none);
        vm.serializeAddress("deploy", "implementation_wrapped_zether_bls12381", und);
    }

    /// @notice Regulated-kinds spec §6.1 (plan T30): with the Zether stack, env version 1 of `NORMAL_ZETHER_REGULATED` (10)
    ///         and `WRAPPED_ZETHER_REGULATED` (11), each `_taxedDeps`' seven `deps` and `_zetherRegulatedLibs`' link closure,
    ///         the releases, version 1, each refused first by `_requireReleaseGas`, `implArgs` the canonical
    ///         `ComplianceRegistry` runtime's code hash (F-11), then both kinds enabled. JSON
    ///         `implementation_{normal,wrapped}_zether_regulated_bls12381`. Never on Hedera (`ZetherLayer`).
    ///         Kind 11's init code by `vm.getCode`, as the PQZ faces': its face is on via-IR in the release build, and a file
    ///         that imports it, this one too, would compile its whole unit through via-IR.
    function _deployZetherRegulated(OpenFactory f, address reg, address smartKeyAccountImpl, address[] memory deps)
        internal
    {
        bytes memory coreArgs = abi.encode(_complianceRegistryCodehash());
        address n = _kindRelease(
            f,
            IOpenFactory.TokenKind.NORMAL_ZETHER_REGULATED,
            "NormalZetherRegulatedToken",
            type(NormalZetherRegulatedToken).creationCode,
            coreArgs,
            _env(f, reg, smartKeyAccountImpl, false, deps, _zetherRegulatedLibs(false))
        );
        address w = _kindRelease(
            f,
            IOpenFactory.TokenKind.WRAPPED_ZETHER_REGULATED,
            "WrappedZetherRegulatedToken",
            vm.getCode("WrappedZetherRegulatedToken.sol:WrappedZetherRegulatedToken"),
            coreArgs,
            _env(f, reg, smartKeyAccountImpl, false, deps, _zetherRegulatedLibs(true))
        );
        vm.serializeAddress("deploy", "implementation_normal_zether_regulated_bls12381", n);
        vm.serializeAddress("deploy", "implementation_wrapped_zether_regulated_bls12381", w);
        f.setTokenKindEnabled(IOpenFactory.TokenKind.NORMAL_ZETHER_REGULATED, true, f.chainUid());
        f.setTokenKindEnabled(IOpenFactory.TokenKind.WRAPPED_ZETHER_REGULATED, true, f.chainUid());
    }

    /// @notice Owner 2026-11-15 (`DEPLOY_PQZ`): the PQZ releases on this factory as `script/pqz/e2e.py` publishes them on its own:
    ///         env version 1 of `NORMAL_PQZ` (4), `WRAPPED_PQZ` (5), `NORMAL_PQZ_REGULATED` (12), `WRAPPED_PQZ_REGULATED` (13), the
    ///         link closure `pqzLibs` (the regulated kinds with `RegulatedLib`), the body modules (`_kindRelease`, module O
    ///         last), `implArgs` with `COMPLIANCE_REGISTRY_CODEHASH` on 12, 13; each release and module after its gate
    ///         (`_requireReleaseGas`, NET-EVM-0006); each kind enabled after its release. JSON `implementation_{normal,wrapped}_pqz`,
    ///         `implementation_{normal,wrapped}_pqz_regulated`, `pqz_key_verifier`.
    ///         pqz-pool L2 Task 27 (PWR-0016, controller call 15): at a set with a pool (`PqzSet.HAS_POOL`) the deps are
    ///         `[PQZ_KEY_VERIFIER or 0, the sink pointer]` (`_poolSink`, PQP-0005) and each kind passes the publish-order
    ///         guard (`PublishGuard.check`) before anything of it is sent: a refusal reverts by its name, kind 5 without a
    ///         proven PQZ key on the line excepted (one named line, kind 5 left for the continuation, `_continuePqz`). No
    ///         `PQZ_KEY_VERIFIER` is row 1 (the zero-dependency env, ARCH-POS-0018). At the set without a pool: as at `dev`
    ///         `854e3f110`, one dependency, the verifier, required. **UNAUDITED.**
    function _deployPqz(OpenFactory f, address reg, address ska, bool isHedera) internal {
        require(
            PqzSet.HAS_POOL || pqzKeyVerifier != address(0),
            "DEPLOY_PQZ: no PQZ_KEY_VERIFIER (deploy.sh evm's pq-verifiers step needs the chain's PQZ precompile)"
        );
        address[] memory deps = new address[](PqzSet.HAS_POOL ? 2 : 1);
        deps[0] = pqzKeyVerifier;
        if (PqzSet.HAS_POOL) deps[1] = _poolSink();
        _pqzKinds(f, reg, ska, isHedera, deps);
    }

    /// @notice The continuation (Task 27, "A fresh deployment"): on an existing factory, each PQZ kind its catalogue holds no
    ///         live release of with this run's payee cap (SAU-0022; none at all, or only of another value: then as the next version,
    ///         the older ones untouched) published as `_deployPqz` does, on kind 4's env 1 (its registry, account
    ///         implementation, Hedera flag and deps): kind 5 once a proven PQZ key is on the line. At a set with a pool that
    ///         env holds the sink pointer: the one zero dependency of a harness's release is refused, its factory's kind 5
    ///         would hold no pool. **UNAUDITED.**
    function _continuePqz(OpenFactory f) internal {
        IFactoryToken.Env memory b = f.tokenEnvOf(IOpenFactory.TokenKind.NORMAL_PQZ, 1);
        require(
            b.registry != address(0), "PQZ continuation: kind 4 has no env 1 on this factory (deploy with DEPLOY_PQZ)"
        );
        require(
            !PqzSet.HAS_POOL || b.deps.length == 2,
            "PQZ continuation: kind 4's env 1 names no sink pointer (a harness's release, not a deployment)"
        );
        _pqzKinds(f, b.registry, b.smartKeyAccountImpl, b.hedera, b.deps);
    }

    function _pqzKinds(OpenFactory f, address reg, address ska, bool isHedera, address[] memory deps) internal {
        uint8[4] memory ks = [4, 5, 12, 13];
        if (PqzSet.HAS_POOL) {
            _checkPqzCreationFit();
            if (deps[0] != address(0)) _pqzFromNode(); // the guard's and `validateEnv`'s two words, from the node
        }
        for (uint256 i; i < 4; ++i) {
            IOpenFactory.TokenKind k = IOpenFactory.TokenKind(ks[i]);
            if (_capReleased(f, k)) continue;
            IFactoryToken.Env memory e = _pqzEnv(f, reg, ska, isHedera, k, deps);
            string memory refusal = PublishGuard.check(ks[i], f.chainUid(), e);
            if (bytes(refusal).length != 0) {
                string memory line = string.concat(
                    refusal, ": kind ", vm.toString(ks[i]), " not published: ", PublishGuard.remedy(refusal)
                );
                if (keccak256(bytes(refusal)) != keccak256(bytes(PublishGuard.KIND5_NO_PROVEN_KEY))) revert(line);
                console.log(line);
                continue;
            }
            string[4] memory names =
                ["NormalPqzToken", "WrappedPqzToken", "NormalPqzRegulatedToken", "WrappedPqzRegulatedToken"];
            string[4] memory keys = [
                "implementation_normal_pqz",
                "implementation_wrapped_pqz",
                "implementation_normal_pqz_regulated",
                "implementation_wrapped_pqz_regulated"
            ];
            if (f.latestVersion(k) != 0) {
                string memory next = vm.toString(f.latestVersion(k) + 1);
                keys[i] = string.concat(keys[i], "_v", next);
                console.log(
                    string.concat(
                        names[i],
                        ": version ",
                        next,
                        ", no live release has the payee cap ",
                        vm.toString(uint256(_bothMaxPayees()))
                    )
                );
            }
            _pqzRelease(f, k, names[i], vm.getCode(string.concat(names[i], ".sol:", names[i])), keys[i], e);
            // the kind's first release switches it on; a later one leaves the admin's switch as it is
            if (f.latestVersion(k) == 1) f.setTokenKindEnabled(k, true, f.chainUid());
        }
    }

    /// @notice PQP-0120's fit check of the PQZ kinds: the creation of a token of each kind with the pool on fits this chain
    ///         (`_checkGasRowsFit`), from this set's measured rows (`test/vectors/pqz-pool-gas/<set>.json`,
    ///         `PqzPoolRelease.t.sol` `test_poolCreation_fitsTheBlock`), before anything of these kinds is sent.
    function _checkPqzCreationFit() internal view {
        uint256 fmp = _freePointer();
        _checkGasRowsFit(
            vm.readFile(string.concat(vm.projectRoot(), "/test/vectors/pqz-pool-gas/", PqzSet.NAME, ".json")),
            _pqzCreationRows()
        );
        _restoreFreePointer(fmp);
    }

    /// @notice `_checkPqzCreationFit`'s rows, kinds 4, 5, 12, 13.
    function _pqzCreationRows() internal pure returns (string[] memory r) {
        r = new string[](4);
        (r[0], r[1]) = ("pqz_pool_createToken_fresh_k4", "pqz_pool_createToken_fresh_k5");
        (r[2], r[3]) = ("pqz_pool_createToken_fresh_k12", "pqz_pool_createToken_fresh_k13");
    }

    /// @notice PQP-0005's sink key of this chain at this build's set, stored once per chain and set (Task 27): SSTORE2's
    ///         code (`0x00 ‖ data`) by CREATE2 through the deterministic deployer under `POOL_SINK_SALT`, so the address
    ///         follows the chain word and the set alone and a later run finds it; code already there is reused only when
    ///         its data is the expansion. `POOL_SINK_POINTER` (`_poolSinkGiven`) names a pointer instead, checked the same
    ///         way. A pointer whose data's hash differs is refused by name and never written to the book. JSON
    ///         `pqz_pool_sink_<set>`.
    function _poolSink() internal returns (address ptr) {
        bytes memory code = PublishGuard.sinkCode(uid);
        ptr = _poolSinkGiven();
        if (ptr == address(0)) {
            bytes memory init = abi.encodePacked(hex"61", uint16(code.length), hex"80600c6000396000f3", code);
            ptr = vm.computeCreate2Address(POOL_SINK_SALT, keccak256(init), CREATE2_FACTORY);
            if (ptr.code.length == 0) {
                (bool ok,) = CREATE2_FACTORY.call(bytes.concat(POOL_SINK_SALT, init));
                require(ok, "PUBLISH_SINK_POINTER: the CREATE2 of the sink key failed");
            }
        }
        require(
            PublishGuard.sinkOk(ptr, uid),
            "PUBLISH_SINK_POINTER: the pointer's data is not PQP-0005's sink key of this chain and set"
        );
        vm.serializeAddress("deploy", string.concat("pqz_pool_sink_", PqzSet.NAME), ptr);
    }

    /// @notice CREATE2 salt of the sink key's pointer: fixed, so one pointer per chain and set whatever `DEPLOY_SALT`.
    bytes32 internal constant POOL_SINK_SALT = keccak256("scaas.pqz.pool.sink.v1");

    /// @notice `POOL_SINK_POINTER` env (default 0: `_poolSink` stores it).
    function _poolSinkGiven() internal view virtual returns (address) {
        return vm.envOr("POOL_SINK_POINTER", address(0));
    }

    /// @notice One PQZ release of `_deployPqz` on env `e` (`_pqzEnv`), `coreArgs` the registry pin on 12, 13. The init code by
    ///         `vm.getCode` (linked as `_module`'s), not embedded in this script: four more embedded releases would grow every
    ///         contract that inherits `DeployBase` (the test harness) past the test's gas.
    function _pqzRelease(
        OpenFactory f,
        IOpenFactory.TokenKind kind,
        string memory name,
        bytes memory code,
        string memory key,
        IFactoryToken.Env memory e
    ) internal {
        bytes memory coreArgs = uint8(kind) >= 8 ? abi.encode(_complianceRegistryCodehash()) : bytes("");
        vm.serializeAddress("deploy", key, _kindRelease(f, kind, name, code, coreArgs, e));
    }

    /// @notice A PQZ kind's env 1: `deps` (`_deployPqz`'s), its closure (`pqzLibs`; `RegulatedLib`, `ConfTaxLib`, `PqzTaxLib`, `PqzPoolTaxLib`, `PqzSecondAuditorTaxLib`, `PqzPoolSecondAuditorTaxLib` on 12, 13).
    function _pqzEnv(
        OpenFactory f,
        address reg,
        address ska,
        bool isHedera,
        IOpenFactory.TokenKind kind,
        address[] memory deps
    ) internal view returns (IFactoryToken.Env memory) {
        bool underlying = kind == IOpenFactory.TokenKind.WRAPPED_PQZ
            || kind == IOpenFactory.TokenKind.WRAPPED_PQZ_REGULATED;
        address[] memory libs = uint8(kind) >= 8 ? withConfTaxLib(pqzLibs(underlying)) : pqzLibs(underlying);
        return _env(f, reg, ska, isHedera, deps, libs);
    }

    /// @notice Two kind-`NORMAL` demo tokens from `f` (dev chains; only when the deployer is the registrar): 6 decimals,
    ///         `PAYABLE`, `supply` each to the deployer, half of each to `holder`; JSON `demo_token`, `demo_token_2`.
    function _demoTokens(OpenFactory f, uint256 supply, address deployer, address holder)
        internal
        returns (address demo, address demo2)
    {
        require(f.noticePeriod() == 0, "DEMO_SUPPLY needs NOTICE_PERIOD=0: a new release is not usable yet");
        demo = _demoToken(f, "SCaaS Demo USD", "bUSD", supply, deployer, "demo");
        demo2 = _demoToken(f, "SCaaS Demo Points", "bPTS", supply, deployer, "demo2");
        if (holder != deployer) {
            IERC20(demo).transfer(holder, supply / 2);
            IERC20(demo2).transfer(holder, supply / 2);
        }
        vm.serializeAddress("deploy", "demo_token_2", demo2);
        vm.serializeAddress("deploy", "demo_token", demo);
    }

    function _demoToken(
        OpenFactory f,
        string memory name,
        string memory symbol,
        uint256 supply,
        address holder,
        bytes32 tokenSalt
    ) private returns (address) {
        IFactoryToken.TokenConfig memory c;
        c.name = name;
        c.symbol = symbol;
        c.decimals = 6;
        c.features = 1 << GovernanceBits.PAYABLE;
        c.initialSupply = supply;
        c.initialHolder = holder;
        return f.createToken(IOpenFactory.TokenKind.NORMAL, 1, abi.encode(c), tokenSalt);
    }

    /// @notice The deploy gate (CTR-GEN-0005): `chainUid()` of the deployed contract equals the chain's `chain_uid`, the word
    ///         derived from the RPC's block 0 hash and chain id.
    function _gate(address c) internal view {
        (bool ok, bytes memory ret) = c.staticcall(abi.encodeWithSignature("chainUid()"));
        require(ok && ret.length == 32 && abi.decode(ret, (bytes32)) == uid, "chainUid() gate");
    }
}
