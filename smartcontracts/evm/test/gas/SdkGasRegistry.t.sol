// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Test.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {UARegistry} from "../../src/ua/UARegistry.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {MldsaVerifier} from "../../src/ua/MlDsa.sol";
import {PqUA} from "../../src/ua/PqUA.sol";
import {WebAuthnP256Verifier} from "../../src/ua/verifiers/WebAuthnP256Verifier.sol";
import {P256Verifier} from "../../src/ua/verifiers/P256Verifier.sol";
import {PqzKeyVerifier} from "../../src/pqz/PqzKeyVerifier.sol";
import {PqzSet} from "../../src/pqz/PqzSet.sol";
import {GasBurner} from "../pqz/PqzStateGas.t.sol";
import {PqzMock} from "../pqz/helpers/PqzMock.sol";
import {UARegistryBase} from "../ua/UARegistryBase.sol";
import {UACall} from "../ua/UACall.sol";
import {ZetherKeys} from "../zether/helpers/ZetherKeys.sol";
import {SdkGasRows} from "./SdkGasOps.sol";
import {SdkGasMeter} from "./SdkGasMeter.sol";

/// The registry writes' base rows (scaas-sdk spec §13.3; controller call, owner auto-run 2026-11-19: every registry write form
/// the SDK builds has a row): real calls on the registry as a deploy configures it (G4, `SdkGasDeploy`), plus ML-DSA-87 on its
/// precompile stand-in (CTR-UA-0039: enabled only where its precompile answers) and `pqz-mlwe` (0x0142) on a `PqzKeyVerifier`.
/// Stand-ins for what forge cannot execute (`stand_in` in the input list): the ML-DSA-87 precompile a `GasBurner` at the
/// calibrated 135,000 + 6 a message word, the `PQZ` precompile a `GasBurner` at the set's calibrated `REGISTER` row
/// (`test/vectors/pqz-gas/<set>.json`: row + 3 a word of its input), each less 2,900 (a cold stand-in against a warm
/// precompile). Every figure is execution gas (regular + EIP-8037 state gas), measured inside the transaction by the meter
/// (`SdkGasMetered`: a large calldata registration sits on EIP-7976's floor, which the SDK prices by the byte itself); only
/// the `fresh` lane, the registry's first write of its kind (what the SDK quotes, `fresh_only` in the input list).
///
/// Rows (kind, entry): `ua-<kind>` `register` (`registerWebAuthn` for `0x0100`), each signing kind's registration with no
/// attribute on its vector PoP (`signatures.json`, `pq_signatures.json`), plus the kind's forced worst case over its vector
/// where the verify rows measured one (`verify_<kind>_worst_extra` / `_varied_extra`; WebAuthn at ua-rs's assertion cap);
/// ML-DSA-44 / -65 on the registry's expanded-key cache (the deploy's path, `ua-<kind>` `cacheExpandedKey` each part first);
/// `kem` `register`, what a KEM key adds (the full key or its hash commit, the worse), and `kem` `setKemKey` (the fill of a
/// commit); `pqz-key` `register`, what a PQZ key adds without its proof (a split's first step), `pqz-pop` with its proof, and
/// `pqz` `storePqzPop` (a split's second step): each an addition measured on ML-DSA-87 (its PoP on the stand-in, so the
/// attributes vary under one key), the KEM key of the `mldsa87` registration blob, the set's self-test `R_REG` key and proof
/// (the PQZ key verifier's probe vector: a canonical key, the set's proof length); `msig`
/// `registerMsig`, `acceptMembership`, `updateMsig`, counted by `members` (EOA members, weight 1, threshold all of them: an
/// update signed by every member, so a member's slope holds one native signature check).
contract SdkGasRegistryTest is SdkGasRows, UARegistryBase, PqzMock {
    address internal constant ML87 = address(uint160(0x5caa0014));
    uint64 internal constant CAP_ML87 = 250_000; // `DeployBase`'s precompile path
    uint64 internal constant CAP_PQZ_MLWE = 4_500_000; // `DeployBase`'s `CAP_PQZ_MLWE`
    uint256 internal constant SG_METER_CALL = 3_038; // `SdkGasMetered`'s, held there by `_meterControl`
    uint256[4] internal SG_MSIG_N = [uint256(2), 4, 8, 16];
    /// the registry's P-256 kinds on OpenZeppelin's Solidity check, as on a chain without 0x100, or ML-DSA-87 on its cached key
    bool internal sgSoft;

    SdkGasMeter internal meter;
    /// the set's self-test `R_REG` key and proof (`statement_register.json`, `proof_pqzl.json`): a canonical PQZ key and its proof
    bytes internal pqzPk;
    bytes internal pqzProof;

    /// The table is measured at the committed set (`gen_set.py`): at another set (`script/pqz/at-set.sh`) every row runs and
    /// nothing is pinned (the PQZ key and proof are the set's own), as `SdkGasConfPqzTest`.
    function _sgCommittedSet() internal view returns (string memory) {
        string memory f = vm.readFile("src/pqz/PqzSet.sol");
        return vm.split(vm.split(f, "The committed one is ")[1], ";")[0];
    }

    function _sgPinned() internal view override returns (bool) {
        return keccak256(bytes(PqzSet.NAME)) == keccak256(bytes(_sgCommittedSet()));
    }

    function test_sdkGas_registryPinnedAtTheCommittedSet() public view {
        assertEq(
            _sgPinned(),
            keccak256(bytes(PqzSet.NAME)) == keccak256("n2304-kmax4096"),
            "pinned at the committed set only"
        );
    }

    function setUp() public override {
        super.setUp();
        _sgSkaSetup(chainUidA);
        UARegistry.KindConfig[] memory keep = new UARegistry.KindConfig[](2);
        keep[0] = UARegistry.KindConfig(UAKinds.MLDSA87, address(_ml87()), CAP_ML87, false, 0);
        keep[1] = UARegistry.KindConfig(UAKinds.PQZ_MLWE, address(_pqzVerifier()), CAP_PQZ_MLWE, false, 0);
        vm.clearMockedCalls();
        vm.etch(ML87, address(new GasBurner(203_712 + 6 - 2_900)).code);
        vm.etch(PQZ, address(new GasBurner(_regRow() - 2_900)).code);
        _sgDeployRegistry(REG_A, chainUidA, keep);
        reg = UARegistry(REG_A);
        meter = new SdkGasMeter();
    }

    // ------------------------------------------------------------------ fixture

    /// ML-DSA-87 on its precompile, its constructor's probe answered by mocks (as `SdkGasVerifyTest._withPq`).
    function _ml87() internal returns (MldsaVerifier) {
        uint256 len = 2592 + 4627;
        (bytes memory valid, bytes memory invalid) = (new bytes(len + 32), new bytes(len + 32));
        valid[0] = 0x01;
        vm.mockCall(ML87, bytes(""), abi.encode(uint256(1)));
        vm.mockCall(ML87, invalid, abi.encode(uint256(0)));
        return new MldsaVerifier(UAKinds.MLDSA87, ML87, valid, invalid, PqUA.probeGas(UAKinds.MLDSA87, 250_000));
    }

    /// The PQZ key verifier on the set's self-test `R_REG` vector, the precompile mocked for its probe (as
    /// `PqzRegistryBase._newPqzVerifier`, PQZL).
    function _pqzVerifier() internal returns (PqzKeyVerifier) {
        bytes memory st = _vecHex("statement_register.json", ".rows[0].stmt");
        bytes memory proof = _vecHex("proof_pqzl.json", ".rows[4].proof");
        _mockSelfTest();
        vm.mockCall(PQZ, abi.encodePacked(uint8(3)), abi.encode(uint256(0)));
        bytes memory input = bytes.concat(_slice(st, 0, 32), PqzSet.PQZL_ID, _slice(st, 64, PqzSet.STMT_REGISTER - 64));
        vm.mockCall(PQZ, abi.encodePacked(uint8(3), uint32(PqzSet.STMT_REGISTER), input, proof), abi.encode(uint256(1)));
        (pqzPk, pqzProof) = (_slice(st, 96, PqzSet.PK), proof);
        return new PqzKeyVerifier(PQZ, PqzSet.PQZL_ID, pqzPk, bytes32(_slice(st, 64, 32)), proof);
    }

    /// The set's calibrated `REGISTER` price: `row + 3 · ⌈input / 32⌉`.
    function _regRow() internal view returns (uint256) {
        string memory f = vm.readFile(string.concat("test/vectors/pqz-gas/", PqzSet.NAME, ".json"));
        return vm.parseJsonUint(f, ".pqzl.REGISTER.row") + 3 * ((vm.parseJsonUint(f, ".pqzl.REGISTER.input") + 31) / 32);
    }

    function _hex4(uint16 k) internal pure returns (string memory) {
        bytes memory h = "0123456789abcdef";
        return string(abi.encodePacked("0x", h[k >> 12], h[(k >> 8) & 15], h[(k >> 4) & 15], h[k & 15]));
    }

    function _ua(uint16 kind) internal view returns (string memory) {
        return string.concat("ua-", _path(kind));
    }

    /// `kind` as a row names it: a kind checked in software where its other row is the precompile's by its path too (`sgSoft`).
    function _path(uint16 kind) internal view returns (string memory) {
        return string.concat(_hex4(kind), !sgSoft ? "" : kind == UAKinds.MLDSA87 ? "-cache" : "-solidity");
    }

    /// Whether the registry checks `kind` on its cached expanded key: every part stored before a signature of it.
    function _cached(uint16 kind) internal view returns (bool) {
        return kind == UAKinds.MLDSA44 || kind == UAKinds.MLDSA65 || (sgSoft && kind == UAKinds.MLDSA87);
    }

    /// The gas of `kind`'s dearest accepted check, its vector's `real`: `_worst` more, and WebAuthn's in Solidity the kind's cap, as
    /// its verify row (`SdkGasVerifyTest._waRest`).
    function _dearest(uint16 kind, uint256 real) internal view returns (uint256) {
        if (!sgSoft) return real + _worst(kind);
        uint256 cap = reg.verifyCap(kind);
        assertLt(real + _worst(kind), cap, "the check fits the kind's cap");
        return kind == 0x0100 ? cap : real + _worst(kind);
    }

    /// The call `cd` by the relayer through the meter (`SdkGasMetered`): its regular and state gas, nothing pinned.
    function _run(bytes memory cd) internal returns (uint256 regular, uint256 state) {
        vm.prank(SG_RELAYER);
        uint256 used = meter.measure(address(reg), cd);
        state = uint256(int256(vm.lastFrameGas().gasStateUsed));
        regular = used - SG_METER_CALL - state;
    }

    function _pinSplit(string memory key, uint256 regular, uint256 state) internal {
        _pin(string.concat(key, "_regular"), regular);
        _pin(string.concat(key, "_state"), state);
        _pin(key, regular + state);
    }

    /// `cd` measured and pinned under `key`, `extra` regular gas added (a kind's worst case over its vector).
    function _row(string memory key, bytes memory cd, uint256 extra) internal returns (uint256 regular, uint256 state) {
        (regular, state) = _run(cd);
        _pinSplit(key, regular + extra, state);
    }

    /// `key` as measured (this run's table, or the pin file).
    function _read(string memory key) internal view returns (uint256 v) {
        bool ok;
        (ok, v) = this.sgRead(key);
        assertTrue(ok, key);
    }

    /// What a kind's forced worst case adds over its vector signature's check, as the verify rows measured it: ed25519 and
    /// SLH-DSA-128s `verify_<kind>_worst_extra`, FN-DSA `verify_<kind>_varied_extra`, WebAuthn its check at ua-rs's assertion
    /// cap (`verify_0x0100_cap_row` + `verify_0x0100_origin_extra`) less its vector's (`verify_0x0100_vector`), P-256 in Solidity
    /// `verify_0x0101_solidity_worst_extra`, ML-DSA-87 on its cached key `verify_0x0134_cache_varied_extra`; else 0.
    function _worst(uint16 kind) internal view returns (uint256) {
        if (!_sgPinned()) return 0;
        if (sgSoft && kind == UAKinds.MLDSA87) return _read("verify_0x0134_cache_varied_extra");
        if (sgSoft) return kind == 0x0101 ? _read("verify_0x0101_solidity_worst_extra") : 0;
        if (kind == 0x0102 || kind == 0x0133) return _read(string.concat("verify_", _hex4(kind), "_worst_extra"));
        if (kind == 0x0132 || kind == 0x0135) return _read(string.concat("verify_", _hex4(kind), "_varied_extra"));
        if (kind == 0x0100) {
            uint256 cap = _read("verify_0x0100_cap_row") + _read("verify_0x0100_origin_extra");
            uint256 vec = _read("verify_0x0100_vector");
            assertGe(cap, vec, "the cap's check at least the vector's");
            return cap - vec;
        }
        return 0;
    }

    function _registerCd(
        uint16 kind,
        bytes memory k,
        IUARegistry.UAAttrs memory a,
        bytes memory pop,
        bytes memory pqzPop
    ) internal pure returns (bytes memory) {
        if (kind == UAKinds.WEBAUTHN_P256) {
            IUARegistry.WebAuthnKey memory w = IUARegistry.WebAuthnKey(
                bytes32(_slice(k, 0, 32)), bytes32(_slice(k, 32, 32)), bytes32(_slice(k, 64, 32))
            );
            return abi.encodeCall(IUARegistry.registerWebAuthn, (w, a, pop, pqzPop));
        }
        return abi.encodeCall(IUARegistry.register, (kind, k, a, pop, pqzPop));
    }

    /// One kind's registration with no attribute, from a snapshot: an ML-DSA kind on the cache first stores each part
    /// (`cacheExpandedKey`, measured: `ua-<kind>_cacheExpandedKey_fresh_p<part>`).
    function _kindRow(uint16 kind, bytes memory k, bytes memory pop) internal {
        uint256 s = vm.snapshotState();
        string memory entry = kind == UAKinds.WEBAUTHN_P256 ? "registerWebAuthn" : "register";
        if (_cached(kind)) {
            for (uint256 p; p < PqUA.mldsaParts(kind); ++p) {
                _row(
                    _k(_ua(kind), "cacheExpandedKey", "fresh", string.concat("p", vm.toString(p))),
                    abi.encodeCall(IUARegistry.cacheExpandedKey, (kind, k, p)),
                    0
                );
            }
        }
        if (kind == UAKinds.WEBAUTHN_P256) {
            // the PoP is stored: the bytes of the longest assertion, not of the vector's
            uint256 c = vm.snapshotState();
            (uint256 real,) = _run(_registerCd(kind, k, _none(), pop, ""));
            vm.revertToState(c);
            vm.mockCall(reg.verifierOf(kind), bytes(""), abi.encode(uint256(1)));
            (uint256 bare,) = _run(_registerCd(kind, k, _none(), pop, ""));
            vm.revertToState(c);
            _row(
                _k(_ua(kind), entry, "fresh", "vector"),
                _registerCd(kind, k, _none(), _longest(kind, pop), ""),
                _dearest(kind, real - bare)
            );
            vm.clearMockedCalls();
        } else {
            _row(_k(_ua(kind), entry, "fresh", "vector"), _registerCd(kind, k, _none(), pop, ""), _worst(kind));
        }
        assertTrue(reg.isRegistered(UAKinds.uaOf(kind, k)), "registered");
        vm.revertToState(s);
    }

    /// A signature of the kind's longest length: a passkey's assertion at ua-rs's cap (`signature_len`, 1,248 bytes), any other
    /// kind's own fixed length.
    function _longest(uint16 kind, bytes memory sig) internal pure returns (bytes memory b) {
        if (kind != UAKinds.WEBAUTHN_P256) return sig;
        b = new bytes(1_248);
        for (uint256 i; i < b.length; ++i) {
            b[i] = 0xa5;
        }
    }

    // ------------------------------------------------------------------ the rows

    /// `ua-<kind>` `register` / `registerWebAuthn` of every signing kind the SDK registers (0x0100 - 0x0108, 0x0130 - 0x0135,
    /// 0x0141), and ML-DSA-44 / -65's `cacheExpandedKey` parts.
    function test_sdkGas_registerKinds() public {
        string memory sj = vm.readFile("../vectors/ua/signatures.json");
        uint256 rows;
        for (uint256 i; vm.keyExistsJson(sj, string.concat(".derived[", vm.toString(i), "]")); ++i) {
            string memory r = string.concat(".derived[", vm.toString(i), "].");
            uint16 kind = uint16(vm.parseJsonUint(sj, string.concat(r, "kind")));
            if (kind > 0x0108 && kind != 0x0141) continue;
            _kindRow(
                kind,
                vm.parseJsonBytes(sj, string.concat(r, "keyData")),
                vm.parseJsonBytes(sj, string.concat(r, "pop.sig"))
            );
            ++rows;
        }
        string memory pj = vm.readFile("../vectors/ua/pq_signatures.json");
        for (uint256 i; vm.keyExistsJson(pj, string.concat(".kinds[", vm.toString(i), "]")); ++i) {
            string memory r = string.concat(".kinds[", vm.toString(i), "].");
            uint16 kind = uint16(vm.parseJsonUint(pj, string.concat(r, "kind")));
            _kindRow(
                kind,
                vm.parseJsonBytes(pj, string.concat(r, "keyData")),
                vm.parseJsonBytes(pj, string.concat(r, "pop.sig"))
            );
            ++rows;
        }
        assertEq(rows, 16, "0x0100 - 0x0108, 0x0141, 0x0130 - 0x0135");
    }

    /// The registrations and payment KEM writes of the P-256 kinds where the chain has no 0x100: the same rows, their kind named
    /// `<kind>-solidity`, on verifiers whose probe finds none. Each holds one check, two entries two.
    function test_sdkGas_registerP256Solidity() public {
        vm.mockCall(address(0x100), bytes(""), bytes(""));
        UARegistry.KindConfig[] memory c = new UARegistry.KindConfig[](2);
        c[0] = UARegistry.KindConfig(UAKinds.WEBAUTHN_P256, address(new WebAuthnP256Verifier()), 400_000, false, 0);
        c[1] = UARegistry.KindConfig(UAKinds.P256, address(new P256Verifier()), 400_000, false, 0);
        vm.clearMockedCalls();
        reg = UARegistry(address(0x5CA50F8));
        _sgDeployRegistry(address(reg), chainUidA, c);
        sgSoft = true;
        string memory sj = vm.readFile("../vectors/ua/signatures.json");
        IUARegistry.KemKey memory kem = this.sgKem("mldsa87");
        for (uint256 i; i < 2; ++i) {
            assertFalse(P256Verifier(c[i].verifier).PRECOMPILE(), "the Solidity path");
            string memory r = string.concat(".derived[", vm.toString(i), "].");
            assertEq(vm.parseJsonUint(sj, string.concat(r, "kind")), c[i].kind, "0x0100, 0x0101");
            _kindRow(
                c[i].kind,
                vm.parseJsonBytes(sj, string.concat(r, "keyData")),
                vm.parseJsonBytes(sj, string.concat(r, "pop.sig"))
            );
            _payKemKind(sj, r, kem);
        }
    }

    /// ML-DSA-87's registration, `cacheExpandedKey` parts and KEM writes where its verifier names no precompile (CTR-UA-0039, ARCH-POS-0018):
    /// the same rows, their kind named `0x0134-cache`, on the deploy's software verifier at its cap. Each holds one check, two entries two.
    function test_sdkGas_registerMldsa87Cache() public {
        UARegistry.KindConfig[] memory c = new UARegistry.KindConfig[](1);
        address v = address(new MldsaVerifier(UAKinds.MLDSA87, address(0), "", "", 0));
        c[0] = UARegistry.KindConfig(UAKinds.MLDSA87, v, 8_850_000, false, 0); // `DeployBase`'s `CAP_MLDSA87`
        reg = UARegistry(address(0x5CA50F9));
        _sgDeployRegistry(address(reg), chainUidA, c);
        sgSoft = true;
        string memory pj = vm.readFile("../vectors/ua/pq_signatures.json");
        string memory r = ".kinds[4].";
        assertEq(vm.parseJsonUint(pj, string.concat(r, "kind")), UAKinds.MLDSA87, "pq_signatures.json kinds[4]");
        _kindRow(
            UAKinds.MLDSA87,
            vm.parseJsonBytes(pj, string.concat(r, "keyData")),
            vm.parseJsonBytes(pj, string.concat(r, "pop.sig"))
        );
        _payKemKind(pj, r, this.sgKem("mldsa87"));
    }

    /// The full KEM key of the registration blob `name` (`registration_blobs.json`), in a frame of its own (a 1 MB file).
    function sgKem(string calldata name) external view returns (IUARegistry.KemKey memory kem) {
        string memory j = vm.readFile("../vectors/ua/registration_blobs.json");
        for (uint256 i;; ++i) {
            string memory b = string.concat(".blobs[", vm.toString(i), "]");
            if (keccak256(bytes(vm.parseJsonString(j, string.concat(b, ".name")))) != keccak256(bytes(name))) continue;
            string memory a = string.concat(b, ".blob.args");
            kem.scheme = uint8(vm.parseJsonUint(j, string.concat(a, ".attrs.kem.scheme")));
            kem.mlkemEk = vm.parseJsonBytes(j, string.concat(a, ".attrs.kem.mlkemEk"));
            kem.x25519 = vm.parseJsonBytes32(j, string.concat(a, ".attrs.kem.x25519"));
            return kem;
        }
    }

    /// `key`: the registration with attributes `a` (and `pqzPop`) less the one without any, on the same ML-DSA-87 key, each
    /// from the snapshot `s` (left as the call left it).
    function _added(
        string memory key,
        bytes memory k,
        bytes memory pop,
        IUARegistry.UAAttrs memory a,
        bytes memory pqzPop,
        uint256 s
    ) internal {
        vm.revertToState(s);
        (uint256 r0, uint256 s0) = _run(_registerCd(UAKinds.MLDSA87, k, _none(), pop, ""));
        vm.revertToState(s);
        (uint256 r1, uint256 s1) = _run(_registerCd(UAKinds.MLDSA87, k, a, pop, pqzPop));
        assertGt(r1, r0, "the attribute adds regular gas");
        assertGt(s1, s0, "the attribute adds state");
        _pinSplit(key, r1 - r0, s1 - s0);
    }

    /// `kem` / `pqz-key` / `pqz-pop` `register` (what an attribute adds), `kem` `setKemKey` and `pqz` `storePqzPop`.
    function test_sdkGas_registerAttrs() public {
        string memory pj = vm.readFile("../vectors/ua/pq_signatures.json");
        string memory r = ".kinds[4].";
        assertEq(vm.parseJsonUint(pj, string.concat(r, "kind")), UAKinds.MLDSA87, "pq_signatures.json kinds[4]");
        bytes memory k = vm.parseJsonBytes(pj, string.concat(r, "keyData"));
        bytes memory pop = vm.parseJsonBytes(pj, string.concat(r, "pop.sig"));
        bytes32 ua = UAKinds.uaOf(UAKinds.MLDSA87, k);
        IUARegistry.KemKey memory kem = this.sgKem("mldsa87");
        (bytes memory pqzKey, bytes memory pqzPop) = (pqzPk, pqzProof);
        assertEq(pqzKey.length, PqzSet.PK, "the set's PQZ key");
        uint256 s = vm.snapshotState();

        IUARegistry.UAAttrs memory full;
        full.kem = kem;
        _added("kem_register_fresh_full", k, pop, full, "", s);
        IUARegistry.UAAttrs memory commit = UACall.commit(full);
        _added("kem_register_fresh_commit", k, pop, commit, "", s);
        IUARegistry.UASig memory none;
        _row("kem_setKemKey_fresh_commit", abi.encodeCall(IUARegistry.setKemKey, (ua, uint64(0), kem, none)), 0);
        (, IUARegistry.KemKey memory stored) = _kemAt(ua);
        assertEq(stored.scheme, kem.scheme, "the commit filled");

        IUARegistry.UAAttrs memory p;
        (p.pqzKey, p.pqzPopHash) = (pqzKey, keccak256(pqzPop));
        _added("pqz-key_register_fresh_mldsa87", k, pop, p, "", s);
        _row("pqz_storePqzPop_fresh_mldsa87", abi.encodeCall(IUARegistry.storePqzPop, (ua, uint64(0), pqzPop)), 0);
        assertGt(reg.pqzPopOf(ua, 0).length, 0, "the proof stored");
        _added("pqz-pop_register_fresh_mldsa87", k, pop, p, pqzPop, s);
        assertGt(reg.pqzPopOf(ua, 0).length, 0, "the proof stored at registration");
        vm.revertToState(s);
    }

    // ------------------------------------------------------------------ payment KEM (ZAP-0054, Task 25a)

    /// `payment-kem-family<f>` `setPaymentKemKey`, per holder key class: `mldsa87` (PQ: its precompile stand-in, a 4,627-byte
    /// signature stored with the key) and `zether-bls12381` (classical: its real Schnorr verifier, 64 B); `fresh` the first
    /// version of `(ua, family)` (the version list's length slot new), `used` a later one. Regular and state apart.
    function _payKemRows(uint8 f) internal {
        string memory kind = string.concat("payment-kem-family", vm.toString(f));
        uint256 s = vm.snapshotState();
        IUARegistry.KemKey memory kem = this.sgKem("mldsa87");
        _payKemPq(kind, f, kem);
        _payKemZether(kind, f, kem);
        vm.revertToState(s);
    }

    /// PQ: the vector ML-DSA-87 key and PoP (pq_signatures.json kinds[4]); the stand-in answers any 4,627-byte signature.
    function _payKemPq(string memory kind, uint8 f, IUARegistry.KemKey memory kem) internal {
        string memory pj = vm.readFile("../vectors/ua/pq_signatures.json");
        bytes memory pop = vm.parseJsonBytes(pj, ".kinds[4].pop.sig");
        bytes32 ua = UACall.register(reg, UAKinds.MLDSA87, vm.parseJsonBytes(pj, ".kinds[4].keyData"), _none(), pop, "");
        IUARegistry.UASig memory sig;
        sig.signature = pop;
        for (uint64 v = 1; v <= 2; ++v) {
            _row(
                _k(kind, "setPaymentKemKey", v == 1 ? "fresh" : "used", "mldsa87"),
                abi.encodeCall(IUARegistry.setPaymentKemKey, (ua, f, v, kem, sig)),
                0
            );
        }
        assertEq(reg.paymentKemCount(ua, f), 2, "two versions");
    }

    /// Classical: a Zether UA (0x0141), its Schnorr over the record on its real verifier.
    function _payKemZether(string memory kind, uint8 f, IUARegistry.KemKey memory kem) internal {
        uint256 x = 0xA11CE5;
        bytes memory y = ZetherKeys.pub(x, true);
        bytes32 ua = UAKinds.uaOf(UAKinds.ZETHER_BLS12381, y);
        bytes32 rd = UAKinds.registrationDigest(ua, UAKinds.ZETHER_BLS12381, 0, UAKinds.kemRecordHash(ua, 0, ""), 0);
        bytes memory pop =
            ZetherKeys.schnorr(x, reg.uaMessage(UAKinds.ZETHER_BLS12381, UAKinds.PURPOSE_POP_V2, rd), true);
        UACall.register(reg, UAKinds.ZETHER_BLS12381, y, _none(), pop, "");
        IUARegistry.UASig memory sig;
        for (uint64 v = 1; v <= 2; ++v) {
            rd = UAKinds.paymentKemRecordDigest(ua, f, v, UAKinds.kemPk(kem));
            sig.signature =
                ZetherKeys.schnorr(x, reg.uaMessage(UAKinds.ZETHER_BLS12381, UAKinds.PURPOSE_PAYMENT_KEM, rd), true);
            _row(
                _k(kind, "setPaymentKemKey", v == 1 ? "fresh" : "used", "zether-bls12381"),
                abi.encodeCall(IUARegistry.setPaymentKemKey, (ua, f, v, kem, sig)),
                0
            );
        }
        assertEq(reg.paymentKemCount(ua, f), 2, "two versions");
    }

    /// Review A-3: `payment-kem-one` / `payment-kem-two` `register` (ZAP-0054's one-transaction form), what one entry (family
    /// 1) and two (families 1 and 2) add to the ML-DSA-87 registration, regular and state apart (`_added`); the entries
    /// signed as `_payKemPq`'s (the stand-in answers any 4,627-byte signature), version 1.
    function test_gas_register_paymentKems() public {
        string memory pj = vm.readFile("../vectors/ua/pq_signatures.json");
        bytes memory k = vm.parseJsonBytes(pj, ".kinds[4].keyData");
        bytes memory pop = vm.parseJsonBytes(pj, ".kinds[4].pop.sig");
        bytes32 ua = UAKinds.uaOf(UAKinds.MLDSA87, k);
        IUARegistry.KemKey memory kem = this.sgKem("mldsa87");
        uint256 s = vm.snapshotState();
        IUARegistry.UAAttrs memory a;
        for (uint8 n = 1; n <= 2; ++n) {
            a.paymentKems = new IUARegistry.UAPaymentKemAttr[](n);
            for (uint8 f = 1; f <= n; ++f) {
                (a.paymentKems[f - 1].family, a.paymentKems[f - 1].version, a.paymentKems[f - 1].kem) = (f, 1, kem);
                a.paymentKems[f - 1].sig.signature = pop;
            }
            _added(
                n == 1 ? "payment-kem-one_register_fresh_mldsa87" : "payment-kem-two_register_fresh_mldsa87",
                k,
                pop,
                a,
                "",
                s
            );
            assertEq(reg.paymentKemCount(ua, n), 1, "the entry published");
        }
        vm.revertToState(s);
    }

    // ----- by the holder's kind: the signature kept beside the key, and its check, are the holder's -----

    struct Holder {
        uint16 kind;
        bytes k;
        bytes pop;
        bytes32 ua;
        /// what its real check costs in a registration, its forced worst case included
        uint256 verify;
        IUARegistry.KemKey kem;
        IUARegistry.UASig sig;
    }

    /// `payment-kem-<kind>` `setPaymentKemKey` (a first version, families 1 and 2), `payment-kem-one-<kind>` and
    /// `payment-kem-two-<kind>` `register` (what one entry and two add to that kind's registration), for every signing kind:
    /// the call with the verifier answering at no cost and a signature of the kind's longest length, plus the kind's real
    /// check as its vector registration measures it (less the same one on the free verifier) and its forced worst case
    /// (`_worst`), once a signature checked. `kem-<kind>` `setKemKey` of version 1 (a chat KEM key, where the kind holds one) the same way.
    function test_gas_paymentKem_byKind() public {
        string memory sj = vm.readFile("../vectors/ua/signatures.json");
        IUARegistry.KemKey memory kem = this.sgKem("mldsa87");
        uint256 rows;
        for (uint256 i; vm.keyExistsJson(sj, string.concat(".derived[", vm.toString(i), "]")); ++i) {
            rows += _payKemKind(sj, string.concat(".derived[", vm.toString(i), "]."), kem);
        }
        string memory pj = vm.readFile("../vectors/ua/pq_signatures.json");
        for (uint256 i; vm.keyExistsJson(pj, string.concat(".kinds[", vm.toString(i), "]")); ++i) {
            rows += _payKemKind(pj, string.concat(".kinds[", vm.toString(i), "]."), kem);
        }
        assertEq(rows, 16, "0x0100 - 0x0108, 0x0141, 0x0130 - 0x0135");
    }

    function _payKemKind(string memory j, string memory at, IUARegistry.KemKey memory kem) internal returns (uint256) {
        Holder memory h;
        h.kind = uint16(vm.parseJsonUint(j, string.concat(at, "kind")));
        if (h.kind > 0x0108 && h.kind < 0x0130) return 0;
        h.k = vm.parseJsonBytes(j, string.concat(at, "keyData"));
        h.pop = vm.parseJsonBytes(j, string.concat(at, "pop.sig"));
        (h.ua, h.kem, h.sig.signature) = (UAKinds.uaOf(h.kind, h.k), kem, _longest(h.kind, h.pop));
        uint256 s = vm.snapshotState();
        if (_cached(h.kind)) {
            for (uint256 p; p < PqUA.mldsaParts(h.kind); ++p) {
                reg.cacheExpandedKey(h.kind, h.k, p);
            }
        }
        uint256 c = vm.snapshotState();
        bytes memory cd = _registerCd(h.kind, h.k, _none(), h.pop, "");
        (uint256 real,) = _run(cd);
        vm.revertToState(c);
        vm.mockCall(reg.verifierOf(h.kind), bytes(""), abi.encode(uint256(1)));
        (uint256 r0, uint256 s0) = _run(cd);
        assertGt(real, r0, "the check costs");
        h.verify = _dearest(h.kind, real - r0);
        uint256 held = vm.snapshotState();
        for (uint8 f = 1; f <= 2; ++f) {
            _row(
                _k(
                    string.concat("payment-kem-", _path(h.kind)),
                    "setPaymentKemKey",
                    "fresh",
                    string.concat("family", vm.toString(f))
                ),
                abi.encodeCall(IUARegistry.setPaymentKemKey, (h.ua, f, 1, h.kem, h.sig)),
                h.verify
            );
            assertEq(reg.paymentKemCount(h.ua, f), 1, "published");
            vm.revertToState(held);
        }
        if (h.kind >= 0x0130 && h.kind <= 0x0135 && h.kind != UAKinds.SLHDSA128S) {
            // a chat KEM key's rotation (version 1): the same record, signed and stored alike
            _row(
                _k(string.concat("kem-", _path(h.kind)), "setKemKey", "fresh", "version1"),
                abi.encodeCall(IUARegistry.setKemKey, (h.ua, 1, h.kem, h.sig)),
                h.verify
            );
        }
        for (uint8 n = 1; n <= 2; ++n) {
            vm.revertToState(c);
            _payKemEntries(h, n, r0, s0);
        }
        vm.clearMockedCalls();
        vm.revertToState(s);
        return 1;
    }

    /// `n` entries of `h` in its registration, less that registration without one (`r0`, `s0`).
    function _payKemEntries(Holder memory h, uint8 n, uint256 r0, uint256 s0) internal {
        IUARegistry.UAAttrs memory a;
        a.paymentKems = new IUARegistry.UAPaymentKemAttr[](n);
        for (uint8 f = 1; f <= n; ++f) {
            a.paymentKems[f - 1] = IUARegistry.UAPaymentKemAttr(f, 1, h.kem, h.sig);
        }
        (uint256 r1, uint256 s1) = _run(_registerCd(h.kind, h.k, a, h.pop, ""));
        assertEq(reg.paymentKemCount(h.ua, n), 1, "the entry published");
        _pinSplit(
            _k(
                string.concat(n == 1 ? "payment-kem-one-" : "payment-kem-two-", _path(h.kind)),
                "register",
                "fresh",
                "vector"
            ),
            r1 - r0 + n * h.verify,
            s1 - s0
        );
    }

    function test_gas_setPaymentKemKey_family1() public {
        _payKemRows(1);
    }

    function test_gas_setPaymentKemKey_family2() public {
        _payKemRows(2);
    }

    // ------------------------------------------------------------------ payment requests (ZAP-0054, Task 25b)

    /// `payment-request-family<f>` `setPaymentRequest`, per holder key class as `_payKemRows` (`mldsa87`: its 4,627-byte
    /// signature stored, `zether-bls12381`: 64 B); `fresh` the first request of `(ua, family, token)` (the list new), `used`
    /// the next. The KEM version they name published first, unmeasured. Task 25d: each with `kemPkHash` zero (the variant
    /// as named) and set to the version's hash (`<variant>-kemhash`, one more storage word).
    function _payReqRows(uint8 f) internal {
        string memory kind = string.concat("payment-request-family", vm.toString(f));
        uint256 s = vm.snapshotState();
        IUARegistry.KemKey memory kem = this.sgKem("mldsa87");
        bytes memory aK = new bytes(f == 1 ? 32 : 64);
        aK[0] = 0xa1;
        aK[aK.length - 1] = 0x01; // every word of aK non-zero: each stored slot new
        _payReqPq(kind, f, kem, aK);
        _payReqZether(kind, f, kem, aK);
        vm.revertToState(s);
    }

    struct Req {
        bytes32 ua;
        uint8 f;
        bytes32 chain;
        uint32 q;
        bytes32 h;
        bytes aK;
    }

    /// The request `(ua, f, chain, 0x70cE, seq q, KEM version 1, kemPkHash h, k 7, aK)` signed by `sig`.
    function _reqCd(Req memory r, IUARegistry.UASig memory sig) internal pure returns (bytes memory) {
        return
            abi.encodeCall(
                IUARegistry.setPaymentRequest, (r.ua, r.f, r.chain, address(0x70cE), r.q, 1, r.h, 7, r.aK, sig)
            );
    }

    function _reqDigest(Req memory r) internal pure returns (bytes32) {
        return UAKinds.paymentRequestDigest(r.ua, r.f, r.chain, address(0x70cE), r.q, 1, r.h, 7, r.aK);
    }

    /// The variant name of a request with `kemPkHash` `h`: `v` for zero, `v-kemhash` set.
    function _hv(string memory v, bytes32 h) internal pure returns (string memory) {
        return h == 0 ? v : string.concat(v, "-kemhash");
    }

    /// PQ: the vector ML-DSA-87 key; the stand-in answers any 4,627-byte signature.
    function _payReqPq(string memory kind, uint8 f, IUARegistry.KemKey memory kem, bytes memory aK) internal {
        string memory pj = vm.readFile("../vectors/ua/pq_signatures.json");
        IUARegistry.UASig memory sig;
        sig.signature = vm.parseJsonBytes(pj, ".kinds[4].pop.sig");
        bytes32 ua = UACall.register(
            reg, UAKinds.MLDSA87, vm.parseJsonBytes(pj, ".kinds[4].keyData"), _none(), sig.signature, ""
        );
        reg.setPaymentKemKey(ua, f, 1, kem, sig);
        uint256 s0 = vm.snapshotState();
        for (uint256 i; i < 2; ++i) {
            bytes32 h = i == 0 ? bytes32(0) : keccak256(UAKinds.kemPk(kem));
            for (uint32 q; q < 2; ++q) {
                _row(
                    _k(kind, "setPaymentRequest", q == 0 ? "fresh" : "used", _hv("mldsa87", h)),
                    _reqCd(Req(ua, f, reg.chainUid(), q, h, aK), sig),
                    0
                );
            }
            assertEq(reg.paymentRequestCount(ua, f, address(0x70cE)), 2, "two requests");
            if (i == 0) vm.revertToState(s0);
        }
    }

    /// Classical: a Zether UA (0x0141), its Schnorr over each request on its real verifier.
    function _payReqZether(string memory kind, uint8 f, IUARegistry.KemKey memory kem, bytes memory aK) internal {
        uint256 x = 0xA11CE5;
        bytes memory y = ZetherKeys.pub(x, true);
        bytes32 ua = UAKinds.uaOf(UAKinds.ZETHER_BLS12381, y);
        bytes32 rd = UAKinds.registrationDigest(ua, UAKinds.ZETHER_BLS12381, 0, UAKinds.kemRecordHash(ua, 0, ""), 0);
        UACall.register(
            reg,
            UAKinds.ZETHER_BLS12381,
            y,
            _none(),
            ZetherKeys.schnorr(x, reg.uaMessage(UAKinds.ZETHER_BLS12381, UAKinds.PURPOSE_POP_V2, rd), true),
            ""
        );
        IUARegistry.UASig memory sig;
        sig.signature = _zPay(x, UAKinds.paymentKemRecordDigest(ua, f, 1, UAKinds.kemPk(kem)));
        reg.setPaymentKemKey(ua, f, 1, kem, sig);
        uint256 s0 = vm.snapshotState();
        for (uint256 i; i < 2; ++i) {
            Req memory r = Req(ua, f, reg.chainUid(), 0, i == 0 ? bytes32(0) : keccak256(UAKinds.kemPk(kem)), aK);
            for (; r.q < 2; ++r.q) {
                sig.signature = _zPay(x, _reqDigest(r));
                string memory v = _hv("zether-bls12381", r.h);
                _row(_k(kind, "setPaymentRequest", r.q == 0 ? "fresh" : "used", v), _reqCd(r, sig), 0);
            }
            assertEq(reg.paymentRequestCount(ua, f, address(0x70cE)), 2, "two requests");
            if (i == 0) vm.revertToState(s0);
        }
    }

    function _zPay(uint256 x, bytes32 digest) internal view returns (bytes memory) {
        return ZetherKeys.schnorr(x, reg.uaMessage(UAKinds.ZETHER_BLS12381, UAKinds.PURPOSE_PAYMENT_KEM, digest), true);
    }

    function test_gas_setPaymentRequest_family1() public {
        _payReqRows(1);
    }

    function test_gas_setPaymentRequest_family2() public {
        _payReqRows(2);
    }

    function _kemAt(bytes32 ua) internal view returns (bytes memory sig, IUARegistry.KemKey memory kem) {
        (kem, sig) = reg.kemKeyAt(ua, 0);
    }

    // ------------------------------------------------------------------ msig

    /// `n` EOA members (secrets `0x5100 + i`), weight 1, threshold `n`: the key data and each member's secret by slot.
    function _eoaMsig(uint256 n) internal pure returns (bytes memory d, uint256[] memory sk) {
        Member[] memory m = new Member[](n);
        for (uint256 i; i < n; ++i) {
            m[i] = Member(UAKinds.EVM_EOA, _pad(vm.addr(0x5100 + i)), 1);
        }
        d = _msigKey(uint16(n), m); // sorts `m` by id
        sk = new uint256[](n);
        for (uint256 i; i < n; ++i) {
            for (uint256 j; j < n; ++j) {
                if (_pad(vm.addr(0x5100 + j)) == m[i].id) sk[i] = 0x5100 + j;
            }
        }
    }

    function _registerMsigCd(bytes memory d) internal pure returns (bytes memory) {
        return abi.encodeCall(
            IUARegistry.registerMsig, (UACall.structure(d), _none(), new IUARegistry.MemberSig[](0), bytes(""))
        );
    }

    /// The line of a counted row over its points `g` at `SG_MSIG_N`: the steepest slope between neighbours (rounded up),
    /// the intercept the largest `g(n) - slope · n`, so the line is at or above every point; pinned as
    /// `<kind>_<entry>_per_item_<variant>` and `<kind>_<entry>_fresh_<variant>`.
    function _line(string memory kind, string memory entry, string memory variant, uint256[4] memory g) internal {
        if (!_sgPinned()) return;
        uint256 s;
        for (uint256 i = 1; i < 4; ++i) {
            assertGe(g[i], g[i - 1], "the cost grows with the count");
            uint256 d = SG_MSIG_N[i] - SG_MSIG_N[i - 1];
            uint256 c = (g[i] - g[i - 1] + d - 1) / d;
            if (c > s) s = c;
        }
        assertGt(s, 0, "a counted row's slope");
        uint256 b;
        for (uint256 i; i < 4; ++i) {
            assertGe(g[i], s * SG_MSIG_N[i], "a positive intercept");
            if (g[i] - s * SG_MSIG_N[i] > b) b = g[i] - s * SG_MSIG_N[i];
        }
        for (uint256 i; i < 4; ++i) {
            assertGe(b + s * SG_MSIG_N[i], g[i], "the line at or above every point");
        }
        _pin(string.concat(kind, "_", entry, "_per_item_", variant), s);
        _pin(string.concat(kind, "_", entry, "_fresh_", variant), b);
    }

    /// The `msig` rows at n = 2, 4, 8, 16 members (keys `msig_<entry>_n<n>_fresh_native`): `registerMsig` (the registry's
    /// first `msig`, no `pop`: an EOA structure is not PQ-eligible), the last slot's `acceptMembership` (the first), then
    /// with every slot accepted the first `updateMsig` (the same structure, every slot enabled, signed by all `n`).
    function test_sdkGas_msig() public {
        uint256[4][3] memory g;
        for (uint256 i; i < 4; ++i) {
            uint256 n = SG_MSIG_N[i];
            sgCountTag = string.concat("n", vm.toString(n), "_");
            (bytes memory d, uint256[] memory sk) = _eoaMsig(n);
            bytes32 ua = UAKinds.uaOf(UAKinds.MSIG, d);
            uint256 snap = vm.snapshotState();
            (uint256 r, uint256 st) = _row(_k("msig", "registerMsig", "fresh", "native"), _registerMsigCd(d), 0);
            g[0][i] = r + st;
            (r, st) = _row(
                _k("msig", "acceptMembership", "fresh", "native"),
                abi.encodeCall(IUARegistry.acceptMembership, (ua, _acceptEoaSig(d, sk[n - 1]))),
                0
            );
            g[1][i] = r + st;
            for (uint256 j; j + 1 < n; ++j) {
                reg.acceptMembership(ua, _acceptEoaSig(d, sk[j]));
            }
            (r, st) = _row(_k("msig", "updateMsig", "fresh", "native"), _updateCd(ua, sk), 0);
            g[2][i] = r + st;
            (uint64 v,,) = reg.msigStateOf(ua);
            assertEq(v, 1, "updated");
            vm.revertToState(snap);
        }
        sgCountTag = "";
        _line("msig", "registerMsig", "native", g[0]);
        _line("msig", "acceptMembership", "native", g[1]);
        _line("msig", "updateMsig", "native", g[2]);
    }

    // ----- an `msig` slot that is an `msig` itself -----

    uint256 internal constant SG_NATIVE = 0x5200;

    /// The `msig` of 16 EOA members (threshold 16), registered, every slot accepted: the largest inner signature by count.
    function _inner16() internal returns (bytes32 ua, bytes memory d, uint256[] memory sk) {
        (d, sk) = _eoaMsig(16);
        ua = UAKinds.uaOf(UAKinds.MSIG, d);
        (bool ok,) = address(reg).call(_registerMsigCd(d));
        assertTrue(ok, "the inner msig");
        for (uint256 j; j < 16; ++j) {
            reg.acceptMembership(ua, _acceptEoaSig(d, sk[j]));
        }
    }

    /// Slot `i` signed over `typed`: by `SG_NATIVE`, or (`sk` given) by the inner `msig`'s 16 members, its version tag empty.
    function _slot(uint16 i, bytes32 typed, uint256[] memory sk)
        internal
        pure
        returns (IUARegistry.MemberSig memory m)
    {
        m.index = i;
        if (sk.length == 0) {
            m.sig = _ecdsa(SG_NATIVE, typed);
            return m;
        }
        m.members = new IUARegistry.InnerSig[](sk.length);
        for (uint256 j; j < sk.length; ++j) {
            m.members[j] = IUARegistry.InnerSig(uint16(j), _ecdsa(sk[j], typed));
        }
    }

    /// The three writes of a 2-of-2 whose second member is `m`, signed by `sk` ([`_slot`]): `registerMsig` beside an
    /// ML-DSA-87 member (a PoP is taken from a PQ-eligible `msig` alone), `acceptMembership` of `m`'s slot and `updateMsig`
    /// signed by both slots beside an EOA.
    function _msigWith(Member memory m, uint256[] memory sk, bytes32 pq)
        internal
        returns (uint256[3] memory r, uint256[3] memory s)
    {
        uint256 snap = vm.snapshotState();
        (r[0], s[0]) = _run(_popCd(m, sk, pq));
        vm.revertToState(snap);
        Member[] memory two = new Member[](2);
        (two[0], two[1]) = (Member(UAKinds.EVM_EOA, _pad(vm.addr(0x5201)), 1), m);
        bytes memory d = _msigKey(2, two);
        (bool ok,) = address(reg).call(_registerMsigCd(d));
        assertTrue(ok, "the outer msig");
        reg.acceptMembership(UAKinds.uaOf(UAKinds.MSIG, d), _acceptEoaSig(d, 0x5201));
        (r[1], s[1]) = _run(_innerAcceptCd(d, m.id, sk));
        (r[2], s[2]) = _run(_innerUpdateCd(d, m.id, sk));
        vm.revertToState(snap);
    }

    function _innerAcceptCd(bytes memory d, bytes32 id, uint256[] memory sk) internal pure returns (bytes memory) {
        bytes32 ua = UAKinds.uaOf(UAKinds.MSIG, d);
        IUARegistry.MemberSig memory m = _slot(_indexOf(d, id), UAKinds.membershipDigest(ua, id), sk);
        return abi.encodeCall(IUARegistry.acceptMembership, (ua, m));
    }

    function _innerUpdateCd(bytes memory d, bytes32 id, uint256[] memory sk) internal view returns (bytes memory) {
        bytes32 ua = UAKinds.uaOf(UAKinds.MSIG, d);
        IUARegistry.MsigStructure memory st = reg.msigOf(ua);
        uint64 until = uint64(block.number + 100);
        bytes32 typed = UAKinds.msigUpdateDigest(ua, chainUidA, address(reg), 1, st, 3, until);
        IUARegistry.MemberSig[] memory sigs = new IUARegistry.MemberSig[](2);
        uint16 i = _indexOf(d, id);
        sigs[i] = _slot(i, typed, sk);
        (sigs[1 - i].index, sigs[1 - i].sig) = (1 - i, _ecdsa(0x5201, typed));
        return abi.encodeCall(IUARegistry.updateMsig, (ua, uint64(1), st, 3, until, sigs, chainUidA));
    }

    function _popCd(Member memory m, uint256[] memory sk, bytes32 pq) internal view returns (bytes memory) {
        Member[] memory two = new Member[](2);
        (two[0], two[1]) = (Member(UAKinds.MLDSA87, pq, 1), m);
        bytes memory d = _msigKey(2, two);
        bytes32 ua = UAKinds.uaOf(UAKinds.MSIG, d);
        bytes32 rd = UAKinds.registrationDigest(ua, UAKinds.MSIG, 0, UAKinds.kemRecordHash(ua, 0, ""), 0);
        uint16 i = _indexOf(d, m.id);
        IUARegistry.MemberSig[] memory pop = new IUARegistry.MemberSig[](2);
        pop[i] = _slot(i, rd, sk);
        (pop[1 - i].index, pop[1 - i].sig) = (1 - i, new bytes(4_627)); // the stand-in answers any
        return abi.encodeCall(IUARegistry.registerMsig, (UACall.structure(d), _none(), pop, bytes("")));
    }

    /// `msig-inner` `registerMsig` / `acceptMembership` / `updateMsig`: what a signing slot that is an `msig` adds over the same
    /// slot held by an EOA, its 16 members (the most the SDK quotes) EOAs all signing. A derived member's own check is its verify
    /// row's, added by the SDK.
    function test_sdkGas_msigInner() public {
        string memory pj = vm.readFile("../vectors/ua/pq_signatures.json");
        bytes32 pq = UACall.register(
            reg,
            UAKinds.MLDSA87,
            vm.parseJsonBytes(pj, ".kinds[4].keyData"),
            _none(),
            vm.parseJsonBytes(pj, ".kinds[4].pop.sig"),
            ""
        );
        (bytes32 inner,, uint256[] memory sk) = _inner16();
        (uint256[3] memory r0, uint256[3] memory s0) =
            _msigWith(Member(UAKinds.EVM_EOA, _pad(vm.addr(SG_NATIVE)), 1), new uint256[](0), pq);
        (uint256[3] memory r1, uint256[3] memory s1) = _msigWith(Member(UAKinds.MSIG, inner, 1), sk, pq);
        string[3] memory e = ["registerMsig", "acceptMembership", "updateMsig"];
        for (uint256 i; i < 3; ++i) {
            assertGt(r1[i], r0[i], "the inner check costs");
            assertGe(s1[i], s0[i], "state");
            _pinSplit(_k("msig-inner", e[i], "fresh", "native16"), r1[i] - r0[i], s1[i] - s0[i]);
        }
    }

    /// `updateMsig` of `ua` to its own structure, every slot enabled, version 1, signed by every slot (`sk` by slot) over the
    /// typed `UAMsigUpdate` (a native member signs the typed digest itself).
    function _updateCd(bytes32 ua, uint256[] memory sk) internal view returns (bytes memory) {
        IUARegistry.MsigStructure memory st = reg.msigOf(ua);
        uint256 enabled = (uint256(1) << st.members.length) - 1;
        uint64 until = uint64(block.number + 100);
        bytes32 typed = UAKinds.msigUpdateDigest(ua, chainUidA, address(reg), 1, st, enabled, until);
        IUARegistry.MemberSig[] memory sigs = new IUARegistry.MemberSig[](sk.length);
        for (uint256 i; i < sk.length; ++i) {
            sigs[i] = IUARegistry.MemberSig(uint16(i), new IUARegistry.InnerSig[](0), _ecdsa(sk[i], typed));
        }
        return abi.encodeCall(IUARegistry.updateMsig, (ua, uint64(1), st, enabled, until, sigs, chainUidA));
    }
}
