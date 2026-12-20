// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {console2} from "forge-std/Test.sol";
import {PqzOffchainBase} from "../helpers/PqzOffchainBase.sol";
import {PqzPoolPins} from "./PqzPoolPins.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {OpenFactory} from "../../../src/factory/OpenFactory.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {UAKinds} from "../../../src/ua/UAKinds.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {Catalogue, pqzEnv} from "../../helpers/Catalogue.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {nid} from "../../helpers/Ids.sol";
import {PQZ_UID} from "../helpers/PqzRegistryBase.sol";

/// The Fable review's B-2 (CTR-PQZ-0028, ARCH-POS-0031): `verifierStrict` prices the verdict, not its own evaluation, which
/// runs inside `createToken`, `pqzSetVerifier`'s proposal and its confirmation. Measured on the widest verifier: a
/// 256-slot `msig`, every slot accepted and able to sign, the slots in ten kind groups whose caps and signature sizes
/// descend (`_verifierWorst`'s three insertion sorts near their worst; the weights 256 down to 1, the sort's worst),
/// threshold 1 (the bound's `c` = 1, a shape it admits). The registry's answers mocked (`kindOf`, `msigOf`,
/// `msigStateOf`, `verifyCap` per kind). With the insertion sorts `createToken` took 63,600,590 regular gas; each call
/// stays under 2^24 (EIP-7825). UNAUDITED.
contract PqzVerifierWideTest is PqzOffchainBase, PqzPoolPins {
    uint256 internal constant TX_CAP = 1 << 24;
    uint256 internal constant N = 256;
    uint64 internal constant NOTICE = 3 days;
    OpenFactory internal fN;

    function setUp() public {
        vm.skip(keccak256(bytes(PqzSet.NAME)) != keccak256("n2304-kmax4096"));
        _offStack();
        fN = new OpenFactory(nid(registrar));
        EnvKit.configure(fN, PQZ_UID, NOTICE, address(0));
        Catalogue.release(
            fN,
            IOpenFactory.TokenKind.NORMAL_PQZ,
            1,
            pqzEnv(address(fN), PQZ_UID, address(reg), address(pqv)),
            type(NormalPqzToken).creationCode
        );
        vm.prank(registrar);
        fN.setTokenKindEnabled(IOpenFactory.TokenKind.NORMAL_PQZ, true, EnvKit.uidOf(address(fN)));
        vm.warp(block.timestamp + NOTICE);
    }

    /// The ten groups, largest signature first; each group's cap below the previous one's (`EVM_EOA`'s the native 400,000).
    function _groups() internal pure returns (uint16[10] memory k, uint256[10] memory cap) {
        k = [
            UAKinds.SLHDSA128S,
            UAKinds.MLDSA87,
            UAKinds.MLDSA65,
            UAKinds.MLDSA44,
            UAKinds.FNDSA1024,
            UAKinds.SECP256K1,
            UAKinds.P256,
            UAKinds.WEBAUTHN_P256,
            UAKinds.EVM_EOA,
            UAKinds.FNDSA512
        ];
        cap = [uint256(1_000_000), 950_000, 900_000, 850_000, 800_000, 750_000, 700_000, 650_000, 400_000, 350_000];
    }

    function _wide(bytes32 ms, bool flat) internal {
        (uint16[10] memory k, uint256[10] memory cap) = _groups();
        for (uint256 g; g < 10; ++g) {
            if (k[g] != UAKinds.EVM_EOA) {
                vm.mockCall(address(reg), abi.encodeCall(IUARegistry.verifyCap, (k[g])), abi.encode(cap[g]));
            }
        }
        IUARegistry.MsigStructure memory m;
        m.threshold = 1;
        m.members = new IUARegistry.MsigMember[](N);
        for (uint256 i; i < N; ++i) {
            uint256 g = flat ? 8 : i * 10 / N;
            bytes32 id =
                k[g] == UAKinds.EVM_EOA ? nid(address(uint160(0xB2000 + i))) : keccak256(abi.encode("B-2 member", i));
            if (k[g] != UAKinds.EVM_EOA) {
                vm.mockCall(address(reg), abi.encodeCall(IUARegistry.kindOf, (id)), abi.encode(k[g]));
            }
            m.members[i] = IUARegistry.MsigMember(k[g], id, flat ? 1 : uint16(N - i));
        }
        vm.mockCall(address(reg), abi.encodeCall(IUARegistry.kindOf, (ms)), abi.encode(UAKinds.MSIG));
        vm.mockCall(address(reg), abi.encodeCall(IUARegistry.msigOf, (ms)), abi.encode(m));
        vm.mockCall(
            address(reg),
            abi.encodeCall(IUARegistry.msigStateOf, (ms)),
            abi.encode(uint64(0), type(uint256).max, type(uint256).max)
        );
    }

    function _create(OpenFactory f, bytes32 v, string memory key) internal returns (NormalPqzToken t) {
        (vMode, vUA) = (PqzCore.OFFCHAIN, v);
        IFactoryToken.TokenConfig memory c = _cfg(uint256(1) << 40);
        c.admin = nid(address(this));
        bytes memory cfg = abi.encode(c);
        (vMode, vUA) = (0, bytes32(0));
        bytes memory cd =
            abi.encodeCall(f.createToken, (IOpenFactory.TokenKind.NORMAL_PQZ, 1, cfg, keccak256(bytes(key))));
        (bool ok, bytes memory ret) = address(f).call(cd);
        if (!ok) {
            assembly ("memory-safe") { revert(add(ret, 32), mload(ret)) }
        }
        _fit(key, cd, vm.lastCallGas());
        t = NormalPqzToken(abi.decode(ret, (address)));
    }

    function _set(NormalPqzToken t, bytes32 v, string memory key) internal {
        bytes memory cd = abi.encodeCall(t.pqzSetVerifier, (v, EnvKit.codeUidOf(address(t))));
        (bool ok, bytes memory ret) = address(t).call(cd);
        if (!ok) {
            assembly ("memory-safe") { revert(add(ret, 32), mload(ret)) }
        }
        _fit(key, cd, vm.lastCallGas());
    }

    function _fit(string memory key, bytes memory cd, Vm.Gas memory g) internal {
        uint256 regular = g.gasTotalUsed;
        uint256 state = uint256(int256(g.gasStateUsed));
        console2.log(string.concat("B-2 ", key, ": regular / state"), regular, state);
        assertLe(regular, TX_CAP, string.concat(key, ": within 2^24 (EIP-7825)"));
        // the pool's pin file only: no SDK row (CI's `sdk_gas.py check --seen` holds the SDK file to the SDK runs)
        uint256 reg = regular - 15_000 - _cdGas(cd);
        _pin(string.concat(key, "_tx"), regular);
        _pin(string.concat(key, "_regular"), reg);
        _pin(string.concat(key, "_state"), state);
        _pin(key, reg + state);
        _pin(string.concat(key, "_calldata"), cd.length);
        _pin(string.concat(key, "_calldataGas"), _cdGas(cd));
    }

    function test_wideMsigVerifier_fitsTheCap() public {
        bytes32 ms = keccak256("B-2 wide verifier");
        _wide(ms, false);
        _create(factory, ms, "pqz_verifier_msig256_createToken");
        NormalPqzToken t = _create(fN, vA, "pqz_verifier_eoa_createToken");
        _set(t, ms, "pqz_verifier_msig256_propose");
        vm.warp(block.timestamp + NOTICE);
        _set(t, ms, "pqz_verifier_msig256_confirm");
        assertEq(t.pqzVerifyConfig().verifier, ms, "the wide verifier assigned");
    }

    /// The control: 256 native slots, equal weights (no sort moves an element).
    function test_wideMsigVerifier_nativeEqual() public {
        bytes32 ms = keccak256("B-2 wide verifier, natives");
        _wide(ms, true);
        _create(factory, ms, "pqz_verifier_msig256_native_createToken");
    }
}
