// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {IUAKindVerifier, IUAPopVerifier} from "../../src/ua/IUAVerifier.sol";
import {UARegistryRegLib} from "../../src/ua/UARegistryRegLib.sol";
import {UARegistry} from "../../src/ua/UARegistry.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {MldsaVerifier} from "../../src/ua/MlDsa.sol";
import {PqUA} from "../../src/ua/PqUA.sol";
import {FndsaVerifier} from "../../src/ua/FnDsa.sol";
import {SlhdsaVerifier} from "../../src/ua/SlhDsa.sol";
import {P256Verifier} from "../../src/ua/verifiers/P256Verifier.sol";
import {console2} from "forge-std/Test.sol";
import {MockVerifier, UARegistryBase} from "./UARegistryBase.sol";
import {BurnAll, GasProbe} from "./UAGas.t.sol";
import {UACall} from "./UACall.sol";
import {DeployGas} from "../../script/DeployGas.sol";

/// P6c: the PQ kinds in registry generation 1 (accounts.md CTR-UA-0017, CTR-UA-0023, §1.8, §1.9; pq-zero-knowledge.md CTR-PQZ-0012,
/// CTR-PQZ-0013). Mock verifiers for the slots, the stored keys and the cache refusals; the
/// real verifiers on smartcontracts/vectors/ua/pq_signatures.json (context A) for T-REG-1/2, T-AUTH-1, the expanded-key
/// cache and T-GAS. Gas is logged (`-vv`).
contract UARegistryPqTest is UARegistryBase {
    uint64 internal constant CAP_MLDSA44 = 4_250_000;
    uint64 internal constant CAP_MLDSA65 = 5_950_000;
    uint64 internal constant CAP_MLDSA87 = 8_850_000; // DeployBase.CAP_MLDSA87: the cached path (owner 2026-11-15)
    uint64 internal constant CAP_FNDSA = 2_500_000;
    uint64 internal constant CAP_SLHDSA = 1_400_000;
    uint256 internal constant TX_CAP = 16_777_216; // EIP-7825

    /// Read per test into memory (a storage copy of the 0.5 MB file would cost millions of gas per access).
    function _pj() internal view returns (string memory) {
        return vm.readFile("../vectors/ua/pq_signatures.json");
    }

    // ----- configuration -----

    /// The `mldsa87` precompile of these tests (CTR-UA-0039: no verifier without one): it answers 1 to the inputs a test allows,
    /// each a real signature of the vectors (noble's verdict; the Solidity verdict on the same rows is `MlDsa.t`'s emulator).
    Eip8355Allowed internal ml87;

    /// Allows the `mldsa87` row `i`'s valid inputs `pk ‖ sig ‖ pq_msg`: `pop`, `popPqz`, the two `sigs`.
    function _allow87(string memory pj, uint256 i) internal {
        bytes memory pk = vm.parseJsonBytes(pj, _row(i, "keyData"));
        string[4] memory f = ["pop", "popPqz", "sigs[0]", "sigs[1]"];
        for (uint256 j; j < 4; ++j) {
            bytes32 m = vm.parseJsonBytes32(pj, _row(i, string.concat(f[j], ".message")));
            ml87.allow(
                keccak256(
                    abi.encodePacked(
                        pk,
                        vm.parseJsonBytes(pj, _row(i, string.concat(f[j], ".sig"))),
                        PqUA.pqMessage(PqUA.tag(0x0134), m)
                    )
                )
            );
        }
    }

    function _realPq() internal returns (UARegistry.KindConfig[] memory c) {
        if (address(ml87) == address(0)) ml87 = new Eip8355Allowed();
        string memory kat = vm.readFile("../vectors/ua/pq_kat.json");
        bytes memory valid = vm.parseJsonBytes(kat, ".kinds.mldsa87.eip8355_probe_valid");
        ml87.allow(keccak256(valid));
        c = new UARegistry.KindConfig[](7);
        c[6] = UARegistry.KindConfig(
            0x0135, address(new FndsaVerifier(0x0135, address(0), "", "", 0)), 5_250_000, false, 0
        ); // CTR-UA-0040, provisional cap
        c[5] = UARegistry.KindConfig(
            0x0134,
            address(
                new MldsaVerifier(
                    0x0134,
                    address(ml87),
                    valid,
                    vm.parseJsonBytes(kat, ".kinds.mldsa87.eip8355_probe_invalid"),
                    PqUA.probeGas(0x0134, 250_000)
                )
            ),
            250_000,
            false,
            0
        );
        c[0] = UARegistry.KindConfig(0x0101, address(new P256Verifier()), 400_000, false, 0);
        c[1] = UARegistry.KindConfig(
            0x0130, address(new MldsaVerifier(0x0130, address(0), "", "", 0)), CAP_MLDSA44, false, 0
        );
        c[2] = UARegistry.KindConfig(
            0x0131, address(new MldsaVerifier(0x0131, address(0), "", "", 0)), CAP_MLDSA65, false, 0
        );
        c[3] = UARegistry.KindConfig(
            0x0132, address(new FndsaVerifier(0x0132, address(0), "", "", 0)), CAP_FNDSA, false, 0
        );
        c[4] = UARegistry.KindConfig(0x0133, address(new SlhdsaVerifier()), CAP_SLHDSA, false, 0);
    }

    /// Mock verifiers for 0x0101, the six PQ kinds and the PQZ key verifier 0x0142, PQ caps `pqCap`.
    function _mockPq(address v, uint64 pqCap) internal pure returns (UARegistry.KindConfig[] memory c) {
        uint16[8] memory ks = [uint16(0x0101), 0x0130, 0x0131, 0x0132, 0x0133, 0x0134, 0x0135, 0x0142];
        c = new UARegistry.KindConfig[](8);
        for (uint256 i; i < 8; ++i) {
            c[i] = UARegistry.KindConfig(ks[i], v, i == 0 ? 400_000 : pqCap, false, 0);
        }
    }

    function _pk(uint16 kind, uint256 salt) internal pure returns (bytes memory pk) {
        uint256 len = kind == 0x0130
            ? 1312
            : kind == 0x0131
                ? 1952
                : kind == 0x0132 ? 897 : kind == 0x0133 ? 32 : kind == 0x0134 ? 2592 : kind == 0x0135 ? 1793 : 16384;
        pk = new bytes(len);
        for (uint256 i; i < len; i += 32) {
            bytes32 w = keccak256(abi.encode(kind, salt, i));
            for (uint256 j; j < 32 && i + j < len; ++j) {
                pk[i + j] = w[j];
            }
        }
        if (kind == 0x0132 || kind == 0x0135) {
            pk[0] = kind == 0x0132 ? bytes1(0x09) : bytes1(0x0a);
            for (uint256 i = 1; i < len; ++i) {
                pk[i] = 0; // every h_i = 0 < q
            }
        }
    }

    /// Slots: every PQ kind and the PQZ key verifier (0x0142) configurable, with its cap; the neighbours are not in the
    /// table.
    function test_pqSlots() public {
        UARegistry r =
            _deploy(REG_A, chainUidA, address(0), false, BUDGET, address(0), true, _mockPq(address(mock), 1_000_000));
        uint16[7] memory on = [uint16(0x0130), 0x0131, 0x0132, 0x0133, 0x0134, 0x0135, 0x0142];
        for (uint256 i; i < 7; ++i) {
            assertTrue(r.kindEnabled(on[i]));
            assertEq(r.verifyCap(on[i]), 1_000_000);
        }
        UARegistry.KindConfig[] memory c = new UARegistry.KindConfig[](1);
        uint16[4] memory refused = [uint16(0x012f), 0x0136, 0x0143, 0x0150];
        for (uint256 i; i < 4; ++i) {
            c[0] = UARegistry.KindConfig(refused[i], address(mock), 50_000, false, 0);
            vm.expectRevert(abi.encodeWithSelector(UARegistry.UAConfig.selector, refused[i]));
            new UARegistry(chainUidA, address(0), false, BUDGET, 1 << 24, address(0), true, c);
        }
    }

    /// CTR-UA-0017: PQ keys are stored (`keyPtr` = SSTORE2(pk), `keyOf`); `auth` carries the signature only.
    function test_pqStored() public {
        UARegistry r =
            _deploy(REG_A, chainUidA, address(0), false, BUDGET, address(0), true, _mockPq(address(mock), 1_000_000));
        uint16[6] memory ks = [uint16(0x0130), 0x0131, 0x0132, 0x0133, 0x0134, 0x0135];
        for (uint256 i; i < 6; ++i) {
            bytes memory pk = _pk(ks[i], 1);
            bytes32 ua = _register(r, ks[i], pk);
            (IUARegistry.Record memory rec,) = r.recordOf(ua);
            assertEq(rec.kind, ks[i]);
            assertEq(rec.keyPtr.code, bytes.concat(hex"00", pk), "SSTORE2(pk)");
            assertEq(r.keyOf(ua), pk);
            bytes memory sig = _sig(pk, r.uaMessage(ks[i], UAKinds.PURPOSE_METATX, DIGEST));
            r.requireAuthorized(ua, UAKinds.PURPOSE_METATX, DIGEST, UACall.auth(ua, abi.encode(bytes(""), sig)));
            vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
            r.requireAuthorized(ua, UAKinds.PURPOSE_METATX, DIGEST, UACall.auth(ua, abi.encode(pk, sig))); // key data in auth: refused
            vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAKeyData.selector, ks[i]));
            UACall.register(r, ks[i], bytes.concat(pk, hex"00"), _none(), "", "");
        }
    }

    /// CTR-UA-0039 (owner Q3): `mldsa87` has config slot 12 of its own, apart from `isPq`'s range; its cap and the PQZ key
    /// verifier's (0x0142, slot 18, where `kind − 0x0130 + 14` would have put it) are two values, each once.
    function test_mldsa87Slot12() public {
        UARegistry.KindConfig[] memory c = _mockPq(address(mock), 1_000_000);
        c[5].cap = 250_000; // 0x0134
        UARegistry r = _deploy(REG_A, chainUidA, address(0), false, BUDGET, address(0), true, c);
        assertEq(r.verifyCap(0x0134), 250_000);
        assertEq(r.verifyCap(0x0142), 1_000_000);
        assertEq(r.verifyCap(0x0141), 0, "slot 13, not configured");
        UARegistry.KindConfig[] memory two = new UARegistry.KindConfig[](2);
        (two[0], two[1]) =
        (
            UARegistry.KindConfig(0x0134, address(mock), 250_000, false, 0),
            UARegistry.KindConfig(0x0134, address(mock), 1, false, 0)
        );
        vm.expectRevert(abi.encodeWithSelector(UARegistry.UAConfig.selector, uint16(0x0134)));
        new UARegistry(chainUidA, address(0), false, BUDGET, 1 << 24, address(0), true, two);
        // a registry configured without it (e.g. a budget it does not fit, CTR-UA-0023): not registrable
        UARegistry off =
            _deploy(address(0x5ca5), chainUidA, address(0), false, BUDGET, address(0), true, _cfgs(address(mock)));
        assertFalse(off.kindEnabled(0x0134));
        bytes memory pk = _pk(0x0134, 2);
        _registerReverts(off, 0x0134, pk, abi.encodeWithSelector(IUARegistry.UAKindDisabled.selector, uint16(0x0134)));
    }

    /// CTR-UA-0040 (owner Q3): `fndsa1024` has config slot 20 of its own, mapped before `isPq`: `kind − 0x0130 + 14` would have
    /// put it in slot 19, `secp256k1`'s. Its cap and `secp256k1`'s are two values, each once; a second `0x0135` is refused.
    function test_fndsa1024Slot20() public {
        UARegistry.KindConfig[] memory m = _mockPq(address(mock), 1_000_000);
        UARegistry.KindConfig[] memory c = new UARegistry.KindConfig[](m.length + 1);
        for (uint256 i; i < m.length; ++i) {
            c[i] = m[i];
        }
        c[6].cap = 5_250_000; // 0x0135
        c[m.length] = UARegistry.KindConfig(UAKinds.SECP256K1, address(mock), 50_000, false, 0);
        UARegistry r = _deploy(REG_A, chainUidA, address(0), false, BUDGET, address(0), true, c);
        assertEq(r.verifyCap(0x0135), 5_250_000);
        assertEq(r.verifyCap(UAKinds.SECP256K1), 50_000);
        assertEq(r.verifyCap(0x0134), 1_000_000);
        UARegistry.KindConfig[] memory two = new UARegistry.KindConfig[](2);
        (two[0], two[1]) =
        (
            UARegistry.KindConfig(0x0135, address(mock), 5_250_000, false, 0),
            UARegistry.KindConfig(0x0135, address(mock), 1, false, 0)
        );
        vm.expectRevert(abi.encodeWithSelector(UARegistry.UAConfig.selector, uint16(0x0135)));
        new UARegistry(chainUidA, address(0), false, BUDGET, 1 << 24, address(0), true, two);
        // without a verifier for it: not registrable
        UARegistry off =
            _deploy(address(0x5ca5), chainUidA, address(0), false, BUDGET, address(0), true, _cfgs(address(mock)));
        assertFalse(off.kindEnabled(0x0135));
        _registerReverts(
            off, 0x0135, _pk(0x0135, 2), abi.encodeWithSelector(IUARegistry.UAKindDisabled.selector, uint16(0x0135))
        );
    }

    /// The cache's refusals: other kinds, a disabled kind, a part past the last, a verifier with a precompile; a wrong
    /// key length.
    function test_cacheRefusals() public {
        UARegistry.KindConfig[] memory c = _realPq();
        UARegistry r = _deploy(REG_A, chainUidA, address(0), false, BUDGET, address(0), true, c);
        bytes memory pk44 = _pk(0x0130, 1);
        // 0x0134 here is on a precompile (`_realPq`), 0x0135 has no cache (CTR-UA-0040 Q4)
        uint16[5] memory others = [uint16(0x0132), 0x0133, 0x0134, 0x0135, 0x0101];
        for (uint256 i; i < 5; ++i) {
            vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAKeyCache.selector, others[i]));
            r.cacheExpandedKey(others[i], pk44, 0);
        }
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAKeyCache.selector, uint16(0x0130)));
        r.cacheExpandedKey(0x0130, pk44, 1);
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAKeyCache.selector, uint16(0x0131)));
        r.cacheExpandedKey(0x0131, _pk(0x0131, 1), 2);
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAKeyData.selector, uint16(0x0130)));
        r.cacheExpandedKey(0x0130, _pk(0x0131, 1), 0);
        // a registry without ML-DSA
        UARegistry none =
            _deploy(address(0x5ca3), chainUidA, address(0), false, BUDGET, address(0), true, _cfgs(address(mock)));
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAKeyCache.selector, uint16(0x0130)));
        none.cacheExpandedKey(0x0130, pk44, 0);
    }

    /// Where the ML-DSA verifier answers through a probed precompile the cache is refused: a cached Solidity path
    /// would exceed the precompile's cap and lock the UA.
    function test_cacheRefusedWithPrecompile() public {
        UARegistry.KindConfig[] memory c = _realPq();
        PrecompileStub stub = new PrecompileStub();
        string memory kat = vm.readFile("../vectors/ua/pq_kat.json");
        bytes memory valid = vm.parseJsonBytes(kat, ".kinds.mldsa44.eip8355_probe_valid");
        stub.set(keccak256(valid));
        c[1].verifier = address(
            new MldsaVerifier(
                0x0130,
                address(stub),
                valid,
                vm.parseJsonBytes(kat, ".kinds.mldsa44.eip8355_probe_invalid"),
                PqUA.probeGas(0x0130, 200_000)
            )
        );
        assertEq(MldsaVerifier(c[1].verifier).PRECOMPILE(), address(stub));
        c[1].cap = 50_000;
        UARegistry pre = _deploy(address(0x5ca4), chainUidA, address(0), false, BUDGET, address(0), true, c);
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAKeyCache.selector, uint16(0x0130)));
        pre.cacheExpandedKey(0x0130, _pk(0x0130, 1), 0);
    }

    // ----- the vectors (real verifiers, context A) -----

    function _row(uint256 i, string memory f) internal pure returns (string memory) {
        return string.concat(".kinds[", vm.toString(i), "].", f);
    }

    /// Stores every part of an ML-DSA key's expanded key, one call each (logged); every part fits one EIP-7825
    /// transaction with its calldata at the EIP-7623 floor (F185: the REGULAR gas of the call as its own transaction, with
    /// the intrinsic and the calldata or the EIP-7976 floor, below 2^24; the EIP-8037 state gas of the stored code is
    /// logged apart: 30.4 M to 40.4 M in all, a 2^24 limit would not hold it).
    function _cache(UARegistry r, uint16 kind, bytes memory pk, string memory name) internal {
        bytes32 ua = r.uaOf(kind, pk);
        for (uint256 p; p < PqUA.mldsaParts(kind); ++p) {
            vm.expectEmit(true, true, false, false, address(r));
            emit IUARegistry.UAKeyCached(ua, kind, p, address(0));
            assertEq(r.cacheExpandedKey(kind, pk, p), ua);
            Vm.Gas memory vg = vm.lastCallGas();
            uint256 g = vg.gasTotalUsed;
            emit log_named_uint(string.concat("cacheExpandedKey ", name, " part ", vm.toString(p)), g);
            emit log_named_uint("  state gas (EIP-8037)", uint256(int256(vg.gasStateUsed)));
            assertLt(g, TX_CAP, "regular gas in one transaction");
            assertTrue(r.expandedKeyOf(ua)[p] != address(0));
        }
        // a second call stores nothing new (front-running gives the same bytes)
        address first = r.expandedKeyOf(ua)[0];
        r.cacheExpandedKey(kind, pk, 0);
        assertEq(r.expandedKeyOf(ua)[0], first);
    }

    /// T-REG-1/2, T-AUTH-1 on pq_signatures.json: PoPs for another chain uid / registry refused; ML-DSA refused
    /// before its cache is complete (the FIPS 204 key exceeds the cap), registered after; every signature passes with
    /// an empty `keyData`; every verify-side negative is `UAUnauthorized`.
    function test_vectors_pq() public {
        string memory pj = _pj();
        UARegistry r = _deploy(REG_A, chainUidA, address(0), false, BUDGET, address(0), true, _realPq());
        uint256 rows;
        uint256 sigs;
        uint256 negs;
        for (uint256 i; vm.keyExistsJson(pj, string.concat(".kinds[", vm.toString(i), "]")); ++i) {
            if (vm.parseJsonUint(pj, _row(i, "kind")) == 0x0134) _allow87(pj, i);
            bytes32 ua = _pqRegister(r, pj, i);
            sigs += _pqSigs(r, pj, i, ua);
            negs += _pqNegatives(r, pj, i, ua);
            ++rows;
        }
        assertEq(rows, 6, "PQ kinds"); // + fndsa1024 (CTR-UA-0040)
        assertEq(sigs, 12, "PQ sigs");
        assertEq(negs, 50, "PQ negatives");
    }

    /// PoP-side refusals, the ML-DSA cache (refused before it is complete), then `register` (logged).
    function _pqRegister(UARegistry r, string memory pj, uint256 i) internal returns (bytes32 ua) {
        uint16 kind = uint16(vm.parseJsonUint(pj, _row(i, "kind")));
        string memory name = vm.parseJsonString(pj, _row(i, "name"));
        bytes memory pk = vm.parseJsonBytes(pj, _row(i, "keyData"));
        ua = vm.parseJsonBytes32(pj, _row(i, "ua"));
        assertEq(
            r.portableRecordDigest(ua, kind, 0, r.kemRecordHash(ua, 0, UACall.kem(""))),
            vm.parseJsonBytes32(pj, _row(i, "pop.popDigest"))
        );
        bytes memory pop = vm.parseJsonBytes(pj, _row(i, "pop.sig"));
        if (kind == 0x0130 || kind == 0x0131) {
            _notCached(r, kind, pk, pop, ua); // no cache yet: refused by name (CTR-UA-0023, owner 2026-11-15)
            _cache(r, kind, pk, name);
        }
        assertEq(vm.parseJsonBytes(pj, _row(i, "popOther.sig")), pop, "UA-8: the PoP is the same in every context");
        for (uint256 n; vm.keyExistsJson(pj, _row(i, string.concat("negatives[", vm.toString(n), "]"))); ++n) {
            string memory ng = _row(i, string.concat("negatives[", vm.toString(n), "]."));
            if (
                vm.parseJsonBool(pj, string.concat(ng, "verifyPop"))
                    && !_isPqzRow(vm.parseJsonString(pj, string.concat(ng, "name")))
            ) {
                _popRefused(r, kind, pk, vm.parseJsonBytes(pj, string.concat(ng, "sig")));
            }
        }
        uint256 g = gasleft();
        assertEq(UACall.register(r, kind, pk, _none(), pop, ""), ua);
        g -= gasleft();
        emit log_named_uint(string.concat("register ", name), g);
        assertEq(r.keyOf(ua), pk);
    }

    /// `c` plus a stand-in `0x0142` R_REG verifier (accepts; it runs after the PoP, which stays real).
    function _withPqz(UARegistry.KindConfig[] memory b) internal returns (UARegistry.KindConfig[] memory c) {
        address rreg = makeAddr("rreg");
        vm.etch(rreg, hex"00");
        vm.mockCall(rreg, abi.encodeWithSelector(IUAPopVerifier.verifyPop.selector), abi.encode(uint256(1)));
        _pqzIdOf(rreg);
        c = new UARegistry.KindConfig[](b.length + 1);
        for (uint256 i; i < b.length; ++i) {
            c[i] = b[i];
        }
        c[b.length] = UARegistry.KindConfig(0x0142, rreg, 1_000_000, false, 0);
    }

    /// The negative that is refused only when registering WITH the PQZ key (a plain-digest PoP offered with a key).
    function _isPqzRow(string memory name) internal pure returns (bool) {
        return keccak256(bytes(name)) == keccak256("pop-without-pqz-key");
    }

    /// UA-6 U2, UA-8 P1: the holders' portable PoP over the registration digest with the PQZ key `h` and its proof hash
    /// `pqzPopHash`: the vector's `popPqz.sig` registers (real signer verifier); pq_signatures.json carries the proof's
    /// hash only, so the key is stored unproven (UA8-D8: no `keyOwner`); a PoP over the plain digest offered with the
    /// key is `UAPoP` (the converse, a keyed PoP offered without the key, runs in `test_vectors_pq`).
    function test_vectors_pqzPop() public {
        string memory pj = _pj();
        UARegistry r = _deploy(REG_A, chainUidA, address(0), false, BUDGET, address(0), true, _withPqz(_realPq()));
        uint256 n;
        for (uint256 i; vm.keyExistsJson(pj, string.concat(".kinds[", vm.toString(i), "]")); ++i) {
            if (!vm.keyExistsJson(pj, _row(i, "popPqz"))) continue;
            if (vm.parseJsonUint(pj, _row(i, "kind")) == 0x0134) _allow87(pj, i);
            uint256 snap = vm.snapshotState(); // the vectors share one PQZ key: one holder per state
            _pqzPopRow(r, pj, i);
            vm.revertToState(snap);
            ++n;
        }
        assertEq(n, 5, "holder kinds"); // mldsa87, fndsa1024 since CTR-UA-0039 / -0040 Q2
    }

    function _pqzPopRow(UARegistry r, string memory pj, uint256 i) internal {
        uint16 kind = uint16(vm.parseJsonUint(pj, _row(i, "kind")));
        bytes memory pk = vm.parseJsonBytes(pj, _row(i, "keyData"));
        bytes32 ua = vm.parseJsonBytes32(pj, _row(i, "ua"));
        IUARegistry.UAAttrs memory a = UACall.attrs(
            vm.parseJsonBytes(pj, _row(i, "pqzKey")), vm.parseJsonBytes32(pj, _row(i, "popPqz.pqzPopHash")), ""
        );
        bytes32 h = vm.parseJsonBytes32(pj, _row(i, "popPqz.pqzKeyHash"));
        if (kind == 0x0130 || kind == 0x0131) _cache(r, kind, pk, vm.parseJsonString(pj, _row(i, "name")));
        assertEq(UAKinds.keyHashOf(UAKinds.PQZ_MLWE, a.pqzKey), h);
        bytes32 kh = r.kemRecordHash(ua, 0, UACall.kem(""));
        assertEq(r.portableRecordDigest(ua, kind, h, kh), vm.parseJsonBytes32(pj, _row(i, "popPqz.popDigest")));
        assertEq(
            r.registrationDigest(ua, kind, h, kh, a.pqzPopHash),
            vm.parseJsonBytes32(pj, _row(i, "popPqz.registrationDigest"))
        );
        _pqzNegatives(r, pj, i, kind, pk, a);
        bytes memory pop = vm.parseJsonBytes(pj, _row(i, "popPqz.sig"));
        assertEq(UACall.register(r, kind, pk, a, pop, ""), ua);
        _assertUnproven(r, ua, a, h);
    }

    function _assertUnproven(UARegistry r, bytes32 ua, IUARegistry.UAAttrs memory a, bytes32 h) internal view {
        (, address ptr, bytes32 ph, bool proven) = r.pqzKeyOf(ua);
        assertEq(ptr.code, bytes.concat(hex"00", a.pqzKey));
        assertEq(ph, a.pqzPopHash);
        assertFalse(proven);
        assertEq(r.keyOwner(h), bytes32(0));
    }

    function _pqzNegatives(
        UARegistry r,
        string memory pj,
        uint256 i,
        uint16 kind,
        bytes memory pk,
        IUARegistry.UAAttrs memory a
    ) internal {
        for (uint256 k; vm.keyExistsJson(pj, _row(i, string.concat("negatives[", vm.toString(k), "]"))); ++k) {
            string memory ng = _row(i, string.concat("negatives[", vm.toString(k), "]."));
            if (!_isPqzRow(vm.parseJsonString(pj, string.concat(ng, "name")))) continue;
            bytes memory sig = vm.parseJsonBytes(pj, string.concat(ng, "sig"));
            vm.expectRevert(IUARegistry.UAPoP.selector);
            UACall.register(r, kind, pk, a, sig, "");
        }
    }

    /// The `metatx` and `member` signatures pass with an empty `keyData` (logged).
    function _pqSigs(UARegistry r, string memory pj, uint256 i, bytes32 ua) internal view returns (uint256 n) {
        bytes32 digest = vm.parseJsonBytes32(pj, ".digest");
        for (; n < 2; ++n) {
            string memory sr = _row(i, string.concat("sigs[", vm.toString(n), "]."));
            bytes32 p = keccak256(
                bytes(string.concat("scaas.ua.purpose.", vm.parseJsonString(pj, string.concat(sr, "purpose")), ".v1"))
            );
            bytes memory auth = abi.encode(bytes(""), vm.parseJsonBytes(pj, string.concat(sr, "sig")));
            IUARegistry.UASig memory au296 = UACall.auth(ua, auth); // converted before the measurement
            uint256 g = gasleft();
            r.requireAuthorized(ua, p, digest, au296);
            g -= gasleft();
            if (n == 0) console2.log(string.concat("requireAuthorized ", vm.parseJsonString(pj, _row(i, "name"))), g);
        }
    }

    /// Every verify-side negative: `UAUnauthorized` for exactly the message the row names.
    function _pqNegatives(UARegistry r, string memory pj, uint256 i, bytes32 ua) internal returns (uint256 n) {
        bytes32 digest = vm.parseJsonBytes32(pj, ".digest");
        uint16 kind = uint16(vm.parseJsonUint(pj, _row(i, "kind")));
        for (; vm.keyExistsJson(pj, _row(i, string.concat("negatives[", vm.toString(n), "]"))); ++n) {
            string memory ng = _row(i, string.concat("negatives[", vm.toString(n), "]."));
            if (vm.parseJsonBool(pj, string.concat(ng, "verifyPop"))) continue;
            bytes32 m = vm.parseJsonBytes32(pj, string.concat(ng, "message"));
            bytes32 p = m == UAKinds.uaMessage(kind, UAKinds.PURPOSE_MEMBER, digest)
                ? UAKinds.PURPOSE_MEMBER
                : UAKinds.PURPOSE_METATX;
            assertEq(m, UAKinds.uaMessage(kind, p, digest), "a message the registry asks");
            bytes memory auth = abi.encode(bytes(""), vm.parseJsonBytes(pj, string.concat(ng, "sig")));
            vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
            r.requireAuthorized(ua, p, digest, UACall.auth(ua, auth));
        }
    }

    function _popRefused(UARegistry r, uint16 kind, bytes memory pk, bytes memory sig) internal {
        vm.expectRevert(IUARegistry.UAPoP.selector);
        UACall.register(r, kind, pk, _none(), sig, "");
    }

    /// CTR-UA-0023 (owner 2026-11-15): an ML-DSA `register` without a precompile before every part is cached.
    function _notCached(UARegistry r, uint16 kind, bytes memory pk, bytes memory sig, bytes32 ua) internal {
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAKeyNotCached.selector, ua));
        UACall.register(r, kind, pk, _none(), sig, "");
    }

    // ----- the ML-DSA cache without a precompile (owner 2026-11-15, CTR-UA-0023 / CTR-UA-0039 Q1) -----

    /// `mldsa44` / `mldsa65` / `mldsa87` in pure Solidity on the registry's cache, at `DeployBase`'s cached caps.
    function _cachedMl() internal returns (UARegistry.KindConfig[] memory c) {
        c = new UARegistry.KindConfig[](3);
        c[0] = UARegistry.KindConfig(
            0x0130, address(new MldsaVerifier(0x0130, address(0), "", "", 0)), CAP_MLDSA44, false, 0
        );
        c[1] = UARegistry.KindConfig(
            0x0131, address(new MldsaVerifier(0x0131, address(0), "", "", 0)), CAP_MLDSA65, false, 0
        );
        c[2] = UARegistry.KindConfig(
            0x0134, address(new MldsaVerifier(0x0134, address(0), "", "", 0)), CAP_MLDSA87, false, 0
        );
    }

    /// The regular gas of the test's last call, its own transaction under `isolate` (intrinsic and calldata included),
    /// x 64/63 as `DeployBase._measuredGas` / `GovDeploy.t.sol` measure; logged with its EIP-8037 state gas.
    function _regular(string memory what) internal returns (uint256 regular) {
        Vm.Gas memory g = vm.lastCallGas();
        regular = g.gasTotalUsed * 64 / 63;
        emit log_named_uint(string.concat(what, " regular"), regular);
        emit log_named_uint(string.concat(what, " state (EIP-8037)"), uint256(int256(g.gasStateUsed)));
    }

    /// c1 (owner 2026-11-15; forge and anvil do not enforce EIP-7825's 2^24, Nethermind does, so it is asserted): `regular x 1.05
    /// < 2^24` for every part transaction, `register` after the cache, and `verifyCached` as its own transaction.
    function _under2p24(string memory what) internal returns (uint256 regular) {
        regular = _regular(what);
        assertLt(regular * 105 / 100, TX_CAP, string.concat(what, ": regular gas x 1.05 < 2^24 (EIP-7825)"));
    }

    /// The c1 run of `pq_signatures.json` row `i` on `r` (`_cachedMl`): `register` refused by name before the cache and with
    /// part 0 only; each part; `register`; then `_c1Verify`.
    function _c1(UARegistry r, MldsaVerifier v, string memory pj, uint256 i) internal returns (uint256 raw) {
        uint16 kind = uint16(vm.parseJsonUint(pj, _row(i, "kind")));
        assertEq(v.KIND(), kind);
        string memory name = vm.parseJsonString(pj, _row(i, "name"));
        bytes memory pk = vm.parseJsonBytes(pj, _row(i, "keyData"));
        bytes memory pop = vm.parseJsonBytes(pj, _row(i, "pop.sig"));
        bytes32 ua = r.uaOf(kind, pk);
        _notCached(r, kind, pk, pop, ua);
        uint256 parts = v.expandedKeyParts();
        assertEq(parts, kind == 0x0130 ? 1 : kind == 0x0131 ? 2 : 3, "parts");
        assertEq(parts, PqUA.mldsaParts(kind), "the one count (F-12)");
        for (uint256 p; p < parts; ++p) {
            assertEq(r.cacheExpandedKey(kind, pk, p), ua);
            _under2p24(string.concat("cacheExpandedKey ", name, " part ", vm.toString(p)));
            if (p + 1 < parts) _notCached(r, kind, pk, pop, ua); // a part missing
        }
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAKeyCache.selector, kind));
        r.cacheExpandedKey(kind, pk, parts); // past the last
        assertEq(UACall.register(r, kind, pk, _none(), pop, ""), ua);
        _under2p24(string.concat("register ", name, " (verifyCached inside)"));
        raw = _c1Verify(r, v, pj, i, ua);
    }

    /// `verifyCached` of row `i`'s PoP on the stored pointers as its own transaction (under 2^24), the
    /// uncached FIPS-key verify (returned), the row's signatures through `requireAuthorized` on the cache.
    function _c1Verify(UARegistry r, MldsaVerifier v, string memory pj, uint256 i, bytes32 ua)
        internal
        returns (uint256 raw)
    {
        string memory name = vm.parseJsonString(pj, _row(i, "name"));
        bytes memory pop = vm.parseJsonBytes(pj, _row(i, "pop.sig"));
        bytes32 m = vm.parseJsonBytes32(pj, _row(i, "pop.message"));
        _call(address(v), abi.encodeCall(v.verifyCached, (_chunks(r, v, ua), m, pop)), "verifyCached");
        _under2p24(string.concat("verifyCached ", name)); // with the transaction's intrinsic and calldata: the cap is PqGas.t.sol's
        _call(
            address(v), abi.encodeCall(v.verify, (vm.parseJsonBytes(pj, _row(i, "keyData")), m, pop)), "FIPS-key verify"
        );
        raw = _regular(string.concat("uncached FIPS-key verify ", name));
        _pqSigs(r, pj, i, ua); // the vector's signatures through `requireAuthorized`, on the cache
    }

    /// A top-level call (its own transaction under `isolate`) that must answer true.
    function _call(address to, bytes memory data, string memory what) internal {
        (bool ok, bytes memory ret) = to.call(data);
        assertTrue(ok && abi.decode(ret, (bool)), what);
    }

    /// The stored part pointers of `ua`, in order, as `verifyCached` takes them.
    function _chunks(UARegistry r, MldsaVerifier v, bytes32 ua) internal view returns (bytes memory) {
        address[3] memory e = r.expandedKeyOf(ua);
        uint256 n = v.expandedKeyParts();
        return
            n == 1 ? abi.encodePacked(e[0]) : n == 2 ? abi.encodePacked(e[0], e[1]) : abi.encodePacked(e[0], e[1], e[2]);
    }

    /// c1 for the three ML-DSA kinds without a precompile (owner 2026-11-15): every part transaction, `register` and
    /// `verifyCached` fit 2^24 with 5 % to spare; the uncached FIPS-key verify of ML-DSA-65 and ML-DSA-87 is OVER 2^24 (the
    /// reason the cache is the only path there; ML-DSA-44's is under it, still over its cap); `register` before the cache is
    /// complete is `UAKeyNotCached`.
    function test_mldsaCache_c1_under2p24() public {
        string memory pj = _pj();
        UARegistry.KindConfig[] memory c = _cachedMl();
        UARegistry r = _deploy(REG_A, chainUidA, address(0), false, BUDGET, address(0), true, c);
        uint256[3] memory rows = [uint256(0), 1, 4];
        uint256[3] memory raw;
        for (uint256 j; j < 3; ++j) {
            raw[j] = _c1(r, MldsaVerifier(c[j].verifier), pj, rows[j]);
        }
        assertLt(raw[0], TX_CAP, "mldsa44 FIPS-key verify: under 2^24");
        assertGt(raw[0], CAP_MLDSA44, "mldsa44 FIPS-key verify: over its cap");
        assertGt(raw[1], TX_CAP, "mldsa65 FIPS-key verify: over 2^24 (EIP-7825)");
        assertGt(raw[2], TX_CAP, "mldsa87 FIPS-key verify: over 2^24 (EIP-7825)");
    }

    /// MD-4 / F-14 (owner 2026-11-15): an `mldsa87` id with only parts 0 + 1, or only 0 + 2, stored is not cached: `register` is
    /// `UAKeyNotCached` (the third `ekPtr` slot counts); with the three, it registers.
    function test_mldsa87_twoOfThreePartsNotCached() public {
        string memory pj = _pj();
        UARegistry r = _deploy(REG_A, chainUidA, address(0), false, BUDGET, address(0), true, _cachedMl());
        bytes memory pk = vm.parseJsonBytes(pj, _row(4, "keyData"));
        bytes memory pop = vm.parseJsonBytes(pj, _row(4, "pop.sig"));
        bytes32 ua = r.uaOf(0x0134, pk);
        r.cacheExpandedKey(0x0134, pk, 0);
        r.cacheExpandedKey(0x0134, pk, 1);
        _notCached(r, 0x0134, pk, pop, ua); // 0 + 1
        uint256 s = vm.snapshotState();
        bytes32 slot1 = bytes32(uint256(_ekBase(r, ua)) + 1);
        r.cacheExpandedKey(0x0134, pk, 2);
        vm.store(address(r), slot1, bytes32(0)); // 0 + 2 only (a part is never deleted: a storage write stands for it)
        assertEq(r.expandedKeyOf(ua)[1], address(0));
        _notCached(r, 0x0134, pk, pop, ua);
        vm.revertToState(s);
        r.cacheExpandedKey(0x0134, pk, 2);
        assertEq(UACall.register(r, 0x0134, pk, _none(), pop, ""), ua);
    }

    /// `UAStore.ekPtr[ua]`'s first slot (layout slot 3 at root 0, `UAStoreLayout.t.sol`), checked against the stored part 0.
    function _ekBase(UARegistry r, bytes32 ua) internal view returns (bytes32 b) {
        b = keccak256(abi.encode(ua, uint256(3)));
        assertEq(address(uint160(uint256(vm.load(address(r), b)))), r.expandedKeyOf(ua)[0], "the ekPtr base");
    }

    /// F-8 (owner 2026-11-15): `requireAuthorized` of an ML-DSA record whose cache is gone (only by a storage write here: parts are
    /// never deleted) reverts `UAKeyNotCached` in code, never the uncached FIPS-key call.
    function test_requireAuthorized_uncachedIsNamed() public {
        string memory pj = _pj();
        UARegistry r = _deploy(REG_A, chainUidA, address(0), false, BUDGET, address(0), true, _cachedMl());
        bytes memory pk = vm.parseJsonBytes(pj, _row(1, "keyData"));
        _cache(r, 0x0131, pk, "mldsa65");
        bytes32 ua = UACall.register(r, 0x0131, pk, _none(), vm.parseJsonBytes(pj, _row(1, "pop.sig")), "");
        _pqSigs(r, pj, 1, ua); // positive control: on the cache
        vm.store(address(r), bytes32(uint256(_ekBase(r, ua)) + 1), bytes32(0)); // part 1 gone
        bytes32 digest = vm.parseJsonBytes32(pj, ".digest");
        string memory sr = _row(1, "sigs[0].");
        bytes32 p = keccak256(
            bytes(string.concat("scaas.ua.purpose.", vm.parseJsonString(pj, string.concat(sr, "purpose")), ".v1"))
        );
        IUARegistry.UASig memory au =
            UACall.auth(ua, abi.encode(bytes(""), vm.parseJsonBytes(pj, string.concat(sr, "sig"))));
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAKeyNotCached.selector, ua));
        r.requireAuthorized(ua, p, digest, au);
    }

    /// MD-5 / F-5 (owner 2026-11-15): each cache part transaction's least working gas limit, bisected (cold, a snapshot reverted
    /// around each try), with its regular share and EIP-8037 state gas: the figures `DeployGas` carries for `DeployBase`'s
    /// deploy-time gate (the regular share + 100,000 rounded up to 10,000; the state gas exactly), and the regular share x 1.05
    /// < 2^24 (EIP-7825).
    function test_mldsaCache_partLeastWorkingGas() public {
        UARegistry r = _deploy(REG_A, chainUidA, address(0), false, BUDGET, address(0), true, _cachedMl());
        string memory pj = _pj();
        uint256[3] memory rows = [uint256(0), 1, 4];
        uint64[3][3] memory reg = DeployGas.regular();
        uint64[3][3] memory st = DeployGas.state();
        for (uint256 j; j < 3; ++j) {
            uint16 kind = uint16(vm.parseJsonUint(pj, _row(rows[j], "kind")));
            bytes memory pk = vm.parseJsonBytes(pj, _row(rows[j], "keyData"));
            for (uint256 p; p < PqUA.mldsaParts(kind); ++p) {
                (uint256 least, uint256 state) = _leastPart(r, kind, pk, p);
                string memory w = string.concat(
                    "cache part least working ", vm.parseJsonString(pj, _row(rows[j], "name")), " part ", vm.toString(p)
                );
                // forge charges a nested call's EIP-8037 state gas to its gas limit: the regular share is the rest
                emit log_named_uint(string.concat(w, " (gas limit of the call, regular + state)"), least);
                emit log_named_uint(string.concat(w, " regular share"), least - state);
                emit log_named_uint(string.concat(w, " state (EIP-8037)"), state);
                assertLt((least - state) * 105 / 100, TX_CAP, "least working regular x 1.05 < 2^24");
                assertLe(
                    least - state + 100_000, reg[j][p], "DeployGas.regular holds it with the intrinsic and calldata"
                );
                assertLt(reg[j][p] - (least - state + 100_000), 10_000, "DeployGas.regular: the measurement rounded up");
                assertEq(state, st[j][p], "DeployGas.state");
                r.cacheExpandedKey(kind, pk, p); // on to the next part
            }
        }
    }

    function _leastPart(UARegistry r, uint16 kind, bytes memory pk, uint256 p)
        internal
        returns (uint256 hi, uint256 state)
    {
        uint256 snap = vm.snapshotState();
        r.cacheExpandedKey(kind, pk, p);
        Vm.Gas memory g = vm.lastCallGas();
        state = uint256(int256(g.gasStateUsed));
        vm.revertToState(snap);
        hi = (g.gasTotalUsed + state) * 2;
        uint256 lo = g.gasTotalUsed / 2;
        snap = vm.snapshotState();
        r.cacheExpandedKey{gas: hi}(kind, pk, p); // the upper end works
        vm.revertToState(snap);
        while (hi - lo > 1000) {
            uint256 mid = (lo + hi) / 2;
            snap = vm.snapshotState();
            try r.cacheExpandedKey{gas: mid}(kind, pk, p) {
                hi = mid;
            } catch {
                lo = mid;
            }
            vm.revertToState(snap);
        }
    }

    /// The `mldsa87` cache's refusals: part 3 past the last; a precompile verifier refuses the cache (`test_cacheRefusedWithPrecompile`).
    function test_mldsa87CacheRefusals() public {
        UARegistry r = _deploy(REG_A, chainUidA, address(0), false, BUDGET, address(0), true, _cachedMl());
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAKeyCache.selector, uint16(0x0134)));
        r.cacheExpandedKey(0x0134, _pk(0x0134, 1), 3);
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAKeyData.selector, uint16(0x0134)));
        r.cacheExpandedKey(0x0134, _pk(0x0131, 1), 0);
    }

    /// Registers the three `mldsa65` keys (cache + PoP) and signatures.json's `p256` key on `r`.
    function _members(UARegistry r, string memory pj) internal {
        bytes memory pk = vm.parseJsonBytes(pj, _row(1, "keyData"));
        _cache(r, 0x0131, pk, "mldsa65 #0");
        UACall.register(r, 0x0131, pk, _none(), vm.parseJsonBytes(pj, _row(1, "pop.sig")), "");
        for (uint256 i; i < 2; ++i) {
            string memory x = string.concat(".extraKeys[", vm.toString(i), "].");
            bytes memory k = vm.parseJsonBytes(pj, string.concat(x, "keyData"));
            _cache(r, 0x0131, k, string.concat("mldsa65 #", vm.toString(i + 1)));
            UACall.register(r, 0x0131, k, _none(), vm.parseJsonBytes(pj, string.concat(x, "pop.sig")), "");
        }
        string memory sj = vm.readFile("../vectors/ua/signatures.json");
        assertEq(vm.parseJsonString(sj, ".derived[1].name"), "p256");
        UACall.register(
            r,
            0x0101,
            vm.parseJsonBytes(sj, ".derived[1].keyData"),
            _none(),
            vm.parseJsonBytes(sj, ".derived[1].pop.sig"),
            ""
        );
    }

    /// T-GAS (accounts.md §1.16): on a precompile-less registry the hybrid {mldsa65, p256} t=2 registers and
    /// authorizes within `verifyBudget`; the treasury {mldsa65 ×3} t=2 is refused (2 × 5.95 M + the hold > 12 M).
    function test_T_GAS_pqHybrid() public {
        string memory pj = _pj();
        UARegistry r = _deploy(REG_A, chainUidA, address(0), false, BUDGET, address(0), true, _withPqz(_realPq()));
        _members(r, pj);
        bytes32 hua = _registerMsig(r, pj, ".msig.hybrid");
        assertEq(hua, vm.parseJsonBytes32(pj, ".msig.hybrid.ua"));
        _sets(r, pj, ".msig.hybrid", hua, 1);
        bytes memory tk = vm.parseJsonBytes(pj, ".msig.treasury.keyData");
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAKeyData.selector, UAKinds.MSIG));
        UACall.register(r, UAKinds.MSIG, tk, _none(), "", "");
    }

    /// T-GAS: at the largest `mldsa65` cap the structure bound admits for the treasury (5,909,000 since CTR-UA-0044's
    /// `MSIG_ACCEPTED_GAS` 3,500; 5,910,000 at 2,500; 5,911,000 before `MSIG_ACCEPTED_GAS`, CTR-UA-0037) the `msig` itself registers (step 4) but not as a PQZ holder (review2 C0-5): 2 x 5.91 M
    /// + the cheapest PQZL debit is over 2^24.
    /// The vector's treasury PoP binds a PQZ key, so its signing sets are not run here with the real verifiers
    /// (`test_T_GAS_pqHybrid` does for the hybrid; `UARegistryPq.t.sol:382` `test_T_GAS_msigPqHold` for the treasury's bound).
    function test_T_GAS_pqTreasury() public {
        string memory pj = _pj();
        UARegistry.KindConfig[] memory c = _realPq();
        c[2].cap = 5_909_000;
        UARegistry r = _deploy(REG_A, chainUidA, address(0), false, BUDGET, address(0), true, _withPqz(c));
        _members(r, pj);
        bytes32 tua = r.uaOf(UAKinds.MSIG, vm.parseJsonBytes(pj, ".msig.treasury.keyData"));
        assertEq(tua, vm.parseJsonBytes32(pj, ".msig.treasury.ua"));
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAPqzHolder.selector, tua));
        _registerMsig(r, pj, ".msig.treasury");
    }

    /// UA-6 U5: a PQ-eligible `msig` registers with its m-of-n PoP (members 0 and 1, weight 1 each, t = 2): the
    /// vector's real member signatures `msig.*.popPqz.pop` over the registration digest with the PQZ key and its proof
    /// hash (no proof bytes: unproven, UA8-D8).
    function _registerMsig(UARegistry r, string memory pj, string memory m) internal returns (bytes32) {
        IUARegistry.UAAttrs memory a = UACall.attrs(
            vm.parseJsonBytes(pj, string.concat(m, ".popPqz.pqzKey")),
            vm.parseJsonBytes32(pj, string.concat(m, ".popPqz.pqzPopHash")),
            ""
        );
        return UACall.register(
            r,
            UAKinds.MSIG,
            vm.parseJsonBytes(pj, string.concat(m, ".keyData")),
            a,
            vm.parseJsonBytes(pj, string.concat(m, ".popPqz.pop")),
            ""
        );
    }

    /// Each valid set authorizes with exactly `verifyBudget` gas; the below-threshold set fails.
    function _sets(UARegistry r, string memory pj, string memory m, bytes32 ua, uint256 valid) internal {
        bytes32 digest = vm.parseJsonBytes32(pj, ".digest");
        uint256 n;
        for (uint256 s; vm.keyExistsJson(pj, string.concat(m, ".sets[", vm.toString(s), "]")); ++s) {
            string memory sr = string.concat(m, ".sets[", vm.toString(s), "].");
            bytes memory auth = vm.parseJsonBytes(pj, string.concat(sr, "auth"));
            if (vm.parseJsonBool(pj, string.concat(sr, "valid"))) {
                IUARegistry.UASig memory au390 = UACall.auth(ua, auth); // converted before the measurement
                uint256 g = gasleft();
                r.requireAuthorized{gas: BUDGET}(ua, UAKinds.PURPOSE_METATX, digest, au390);
                g -= gasleft();
                emit log_named_uint(
                    string.concat("requireAuthorized ", m, " ", vm.parseJsonString(pj, string.concat(sr, "name"))), g
                );
                ++n;
            } else {
                vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
                r.requireAuthorized(ua, UAKinds.PURPOSE_METATX, digest, UACall.auth(ua, auth));
            }
        }
        assertEq(n, valid);
    }

    /// The msig bound with PQ caps (register step 4, P6c): members burning their whole cap authorize within
    /// `verifyBudget` at the largest cap the bound admits; one more thousand gas of cap and the structure is refused.
    function test_T_GAS_msigPqHold() public {
        MockVerifier burner = new MockVerifier(0, 5_900_000);
        // CTR-UA-0044 (TODO 3ze): MSIG_ACCEPTED_GAS 2,500 -> 3,500 moves the largest cap 5,910,000 -> 5,909,000
        (UARegistry r, bytes memory d) = _burnMembers(REG_A, address(burner), 5_909_000);
        bytes32 id = r.uaOf(UAKinds.MSIG, d);
        bytes32 ua = UACall.register(
            r, UAKinds.MSIG, d, _none(), _burnSigs(r, d, id, UAKinds.PURPOSE_POP_V2, _regDigest(id, UAKinds.MSIG)), ""
        );
        r.requireAuthorized{gas: BUDGET}(
            ua,
            UAKinds.PURPOSE_METATX,
            DIGEST,
            UACall.auth(ua, abi.encode(d, _burnSigs(r, d, ua, UAKinds.PURPOSE_METATX, DIGEST)))
        );
        (UARegistry r2,) = _burnMembers(address(0x5ca6), address(burner), 5_910_000);
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAKeyData.selector, UAKinds.MSIG));
        UACall.register(r2, UAKinds.MSIG, d, _none(), "", "");
    }

    /// Three `mldsa65` UAs on mock verifiers with cap `cap` at `where`, and the treasury {×3, w1} t=2 over them.
    function _burnMembers(address where, address burner, uint64 cap) internal returns (UARegistry r, bytes memory d) {
        r = _deploy(where, chainUidA, address(0), false, BUDGET, address(0), true, _mockPq(_pqzIdOf(burner), cap));
        Member[] memory m = new Member[](3);
        for (uint256 i; i < 3; ++i) {
            m[i] = Member(0x0131, _register(r, 0x0131, _pk(0x0131, i)), 1);
        }
        d = _msigKey(2, m);
    }

    /// Members 0 and 1 sign `(purpose, digest)` (mock signatures, stored kind: no key data): `abi.encode(MemberSig[])`.
    function _burnSigs(UARegistry r, bytes memory d, bytes32 ua, bytes32 purpose, bytes32 digest)
        internal
        pure
        returns (bytes memory)
    {
        bytes32 md = _memberDigest(ua, purpose, digest);
        IUARegistry.MemberSig[] memory sigs = new IUARegistry.MemberSig[](2);
        for (uint256 i; i < 2; ++i) {
            bytes memory pk = _pk(0x0131, _saltOf(r, d, i));
            sigs[i] = IUARegistry.MemberSig(
                uint16(i), new IUARegistry.InnerSig[](0), _sig(pk, r.uaMessage(0x0131, UAKinds.PURPOSE_MEMBER, md))
            );
        }
        return abi.encode(sigs);
    }

    /// The salt of the `_pk(0x0131, salt)` key that sits at member index `i` of `d` (members are sorted by id).
    function _saltOf(UARegistry r, bytes memory d, uint256 i) internal pure returns (uint256) {
        for (uint256 s; s < 3; ++s) {
            if (_indexOf(d, r.uaOf(0x0131, _pk(0x0131, s))) == i) return s;
        }
        revert("member");
    }

    // ----- fix round 1: gen 2 hand-off (C6-8, CTR-UA-0023) -----

    /// A gen-2 `msig` {native SmartKeyAccount clone, `mldsa65` handed to gen 1} t=2, every capped call burning its whole
    /// cap, a real-size (3,309 B) signature: registered at exactly its bound (one gas less is refused), it authorizes
    /// with exactly the bound as the `requireAuthorized` frame's gas (gen 2 holds for the handed member too).
    function test_T_GAS_pqHandedAtBudget() public {
        (UARegistry home, address impl, bytes32 mlId) = _handedHome();
        address a = address(0x5d10);
        vm.etch(a, abi.encodePacked(hex"363d3d373d3d3d363d73", impl, hex"5af43d82803e903d91602b57fd5bf3"));
        Member[] memory m = new Member[](2);
        m[0] = Member(0x0131, mlId, 1);
        m[1] = Member(UAKinds.EVM_EOA, _pad(a), 1);
        bytes memory d = _msigKey(2, m);
        // gen 1's hold inside gen 2's 63/64, and the walk of one generation (LINE_HOP_GAS, spec 2026-11-19-registry-verify-only-kinds §4 P3)
        uint256 held = CAP_MLDSA65 + CAP_MLDSA65 / 63 + 5_000 + UARegistryRegLib.LINE_HOP_GAS;
        uint256 bound = 445_000 + 45_000 + held + (held - 400_000) / 63 + 3_500; // MSIG_ACCEPTED_GAS (3ze: 2,500 -> 3,500)
        UARegistry.KindConfig[] memory none = new UARegistry.KindConfig[](0);
        UARegistry tight =
            _deploy(address(0x5d20), chainUidA, address(home), false, uint64(bound - 1), impl, true, none);
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAKeyData.selector, UAKinds.MSIG));
        UACall.register(tight, UAKinds.MSIG, d, _none(), "", "");
        UARegistry r = _deploy(address(0x5d21), chainUidA, address(home), false, uint64(bound), impl, true, none);
        // U5: PQ-eligible (native weight 1 < t = 2), so an m-of-n PoP; BurnAll accepts any signature
        IUARegistry.MemberSig[] memory pop = new IUARegistry.MemberSig[](2);
        for (uint16 i; i < 2; ++i) {
            pop[i] =
                IUARegistry.MemberSig(i, new IUARegistry.InnerSig[](0), new bytes(i == _indexOf(d, mlId) ? 3309 : 65));
        }
        bytes32 ua = UACall.register(r, UAKinds.MSIG, d, _none(), abi.encode(pop), "");
        uint256 least = _handedLeast(r, d, ua, mlId, bound);
        emit log_named_uint("gen-2 handed mldsa65 bound", bound);
        emit log_named_uint("  least requireAuthorized frame gas", least);
    }

    function _handedHome() internal returns (UARegistry home, address impl, bytes32 mlId) {
        impl = address(new BurnAll());
        UARegistry.KindConfig[] memory c = new UARegistry.KindConfig[](1);
        c[0] = UARegistry.KindConfig(0x0131, address(new BurnAll()), CAP_MLDSA65, false, 0);
        home = _deploy(address(0x5d00), chainUidA, address(0), false, BUDGET, impl, true, c);
        mlId = UACall.register(home, 0x0131, _pk(0x0131, 1), _none(), "", "");
    }

    /// Asserts `requireAuthorized` succeeds with `bound` gas (3,309 B ML-DSA-65 signature); returns the least frame gas.
    function _handedLeast(UARegistry r, bytes memory d, bytes32 ua, bytes32 mlId, uint256 bound)
        internal
        returns (uint256 hi)
    {
        IUARegistry.MemberSig[] memory s = new IUARegistry.MemberSig[](2);
        for (uint16 i; i < 2; ++i) {
            s[i] =
                IUARegistry.MemberSig(i, new IUARegistry.InnerSig[](0), new bytes(i == _indexOf(d, mlId) ? 3309 : 65));
        }
        bytes memory call =
            abi.encodeCall(r.requireAuthorized, (ua, UAKinds.PURPOSE_METATX, DIGEST, UACall.auth(ua, _msigAuth(d, s))));
        GasProbe p = new GasProbe();
        assertTrue(p.probe(address(r), call, bound), "authorizes with its bound");
        uint256 lo;
        for (hi = bound; hi - lo > 1;) {
            uint256 mid = (lo + hi) / 2;
            if (p.probe(address(r), call, mid)) hi = mid;
            else lo = mid;
        }
    }

    /// Half of an `mldsa65` expanded key (part 0 of 2) does not satisfy the registry: refused by name (`UAKeyNotCached`,
    /// CTR-UA-0023, owner 2026-11-15; before it the PoP failed as `UAPoP`).
    function test_halfCacheRefusesPop() public {
        string memory pj = _pj();
        UARegistry r = _deploy(REG_A, chainUidA, address(0), false, BUDGET, address(0), true, _realPq());
        bytes memory pk = vm.parseJsonBytes(pj, _row(1, "keyData"));
        r.cacheExpandedKey(0x0131, pk, 0);
        _notCached(r, 0x0131, pk, vm.parseJsonBytes(pj, _row(1, "pop.sig")), r.uaOf(0x0131, pk));
    }

    /// Gen 2 hands PQ records to gen 1: it authorizes with gen 1's cache, which its `expandedKeyOf` reads there; none of its own.
    function test_gen2PqHandoff() public {
        string memory pj = _pj();
        UARegistry r = _deploy(REG_A, chainUidA, address(0), false, BUDGET, address(0), true, _realPq());
        UARegistry.KindConfig[] memory none = new UARegistry.KindConfig[](0);
        UARegistry g2 = _deploy(address(0x5d30), chainUidA, address(r), false, BUDGET, address(0), true, none);
        bytes memory pk = vm.parseJsonBytes(pj, _row(0, "keyData"));
        assertEq(uint16(vm.parseJsonUint(pj, _row(0, "kind"))), 0x0130);
        _cache(r, 0x0130, pk, "mldsa44");
        bytes32 ua = UACall.register(r, 0x0130, pk, _none(), vm.parseJsonBytes(pj, _row(0, "pop.sig")), "");
        _pqSigs(g2, pj, 0, ua);
        // spec 2026-11-19-registry-verify-only-kinds §3 (F12): gen 2 forwards `expandedKeyOf` to the holder, gen 1's cache
        address[3] memory z = g2.expandedKeyOf(ua);
        assertEq(keccak256(abi.encode(z)), keccak256(abi.encode(r.expandedKeyOf(ua))));
        assertTrue(z[0] != address(0));
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAKeyCache.selector, uint16(0x0130)));
        g2.cacheExpandedKey(0x0130, pk, 0);
    }

    // The `pqz-mlwe` `authRef` cases (CTR-PQZ-0012 before UA-6) are in legacy/ua6/test/ua/UARegistryPq.t.sol; the PQZ key
    // attribute is tested in `UARegistryUA6.t.sol`.
}

/// A precompile stand-in for the probe: the word 1 for the one input whose hash is set, else the word 0.
contract PrecompileStub {
    bytes32 public good;

    function set(bytes32 h) external {
        good = h;
    }

    fallback(bytes calldata input) external returns (bytes memory) {
        return abi.encode(keccak256(input) == good ? uint256(1) : uint256(0));
    }
}

/// A stand-in precompile that answers the 32-byte word 1 to the inputs it was told, else 0 (EIP-8355's output form).
contract Eip8355Allowed {
    mapping(bytes32 => bool) public ok;

    function allow(bytes32 h) external {
        ok[h] = true;
    }

    fallback(bytes calldata input) external returns (bytes memory) {
        return abi.encode(ok[keccak256(input)] ? uint256(1) : uint256(0));
    }
}
