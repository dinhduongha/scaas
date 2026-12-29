// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {UARegistry} from "../../src/ua/UARegistry.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {MtxPipelineLib} from "../../src/metatx/MtxPipelineLib.sol";
import {Sha512} from "../../src/common/Sha512.sol";
import {Ed25519} from "../../src/common/Ed25519.sol";
import {P256Verifier} from "../../src/ua/verifiers/P256Verifier.sol";
import {WebAuthnP256Verifier} from "../../src/ua/verifiers/WebAuthnP256Verifier.sol";
import {Bip340Verifier} from "../../src/ua/verifiers/Bip340Verifier.sol";
import {Secp256k1Verifier} from "../../src/ua/verifiers/Secp256k1Verifier.sol";
import {Ed25519Verifier} from "../../src/ua/verifiers/Ed25519Verifier.sol";
import {
    SchnorrBn254Verifier,
    SchnorrBls12381Verifier,
    BlsMinSigBls12381Verifier,
    BlsMinSigBn254Verifier,
    ZetherSchnorrBls12381Verifier
} from "../../src/ua/verifiers/PairingVerifiers.sol";
import {MldsaVerifier} from "../../src/ua/MlDsa.sol";
import {FndsaVerifier} from "../../src/ua/FnDsa.sol";
import {SlhdsaVerifier, SlhDsaSha2128s} from "../../src/ua/SlhDsa.sol";
import {PqUA} from "../../src/ua/PqUA.sol";
import {GasBurner} from "../pqz/PqzStateGas.t.sol";
import {UARegistryBase} from "../ua/UARegistryBase.sol";
import {UACall} from "../ua/UACall.sol";
import {Vm} from "forge-std/Test.sol";
import {Base64} from "@openzeppelin/contracts/utils/Base64.sol";
import {P256} from "@openzeppelin/contracts/utils/cryptography/P256.sol";
import {SdkGasRows} from "./SdkGasOps.sol";
import {BlsMultiKit} from "../ua/BlsMultiKit.sol";
import {UAStore} from "../../src/ua/UAStore.sol";

/// The copy-cost forwarder (owner 2026-11-19): what a token does with a signature, nothing else: the token's own
/// `MtxPipelineLib._authorize` (a native id: the pool and key-data guards, then `SigCheck.isValid`; a derived one: the
/// registry's `requireAuthorized`, the `UASig` copied from calldata into the call). Owner 2026-11-19 (the sampled check):
/// a bare `SigCheck.isValid` as the native reference was 938 gas cheaper than the token's native path and its derived
/// side 231 cheaper, so every verify delta stood about 707 above the token's.
contract SdkGasForwarder {
    address internal immutable REG;
    bytes32 internal immutable SKA;

    constructor(IUARegistry reg_) {
        (REG, SKA) = (address(reg_), UARegistry(address(reg_)).smartKeyCloneHash());
    }

    function check(bytes32 from, bytes32 purpose, bytes32 digest, IUARegistry.UASig calldata auth) external view {
        MtxPipelineLib.Ctx memory c;
        (c.registry, c.skaCloneCodehash) = (REG, SKA);
        MtxPipelineLib._authorize(c, from, purpose, digest, auth);
    }
}

/// A5 (owner 2026-11-19): SLH-DSA-128s's verify path as `SlhDsaSha2128s.verify` runs it, each hypertree layer's WOTS+
/// message the real one (`worst` false) or forced to 0 (`worst` true: 510 chain steps a layer, the most work any input can
/// force; `PqGas.t.sol`'s `SlhWorstCase`). The difference of the two runs is what the worst case adds over the vector.
contract SdkGasSlh {
    function run(bytes calldata pk, bytes calldata mprime, bytes calldata sig, bool worst)
        external
        view
        returns (uint256 node)
    {
        bytes32 seed = bytes32(pk[0:16]);
        bytes32 inner = sha256(abi.encodePacked(bytes16(sig[0:16]), bytes16(seed), bytes16(pk[16:32]), mprime));
        uint256 dg = uint256(sha256(abi.encodePacked(bytes16(sig[0:16]), bytes16(seed), inner, uint32(0))));
        uint256 idxTree = (dg >> 32) & ((1 << 54) - 1);
        uint256 idxLeaf = (dg >> 16) & 0x1ff;
        uint256 b = SlhDsaSha2128s.buf(seed, 160);
        uint256 t = SlhDsaSha2128s.buf(seed, 704);
        node = SlhDsaSha2128s.forsPk(sig, dg >> 88, idxTree, idxLeaf, b, t);
        for (uint256 j; j < 7; ++j) {
            if (j != 0) {
                idxLeaf = idxTree & 0x1ff;
                idxTree >>= 9;
            }
            node = SlhDsaSha2128s.xmssPk(
                sig, SlhDsaSha2128s.HT_OFF + j * SlhDsaSha2128s.XMSS_LEN, worst ? 0 : node, j, idxTree, idxLeaf, b, t
            );
        }
    }
}

/// The Solidity P-256 check the verifiers run on a chain without 0x100, on a chosen digest.
contract SdkGasP256 {
    function run(bytes32 h, bytes32 r, bytes32 s, bytes32 x, bytes32 y) external view returns (bool) {
        return P256.verifySolidity(h, r, s, x, y);
    }
}

/// Meters a call: the gas `target` used, its frame's own.
contract SdkGasMeter {
    function run(address target, bytes calldata cd) external returns (uint256 g) {
        g = gasleft();
        (bool ok, bytes memory ret) = target.call(cd);
        g -= gasleft();
        if (!ok) {
            assembly ("memory-safe") { revert(add(ret, 32), mload(ret)) }
        }
    }
}

/// Answers `true` to every call at once: the stand-in for a verifier's `verify`, `verifyPop` and `verifyMinimal`.
contract SdkGasAcceptAny {
    fallback() external {
        assembly ("memory-safe") {
            mstore(0, 1)
            return(0, 32)
        }
    }
}

/// The verify rows of the classical kinds (owner 2026-11-19, part 3b): the execution gas of the forwarder's `check` for a
/// signer kind, its calldata subtracted, minus the native key's (the reference signer, whose path makes no registry call);
/// the generator stores the difference (both metered by `SdkGasMeter`). Real verifiers on the gen-1 caps (`UARegistryVectors.t.sol`'s registry), each UA
/// registered with its vector PoP and checked with its vector signature under `metatx`
/// (`smartcontracts/vectors/ua/signatures.json`, `derived[]`); P-256 on the 0x100 precompile. Keys `verify_<kind>`
/// (4 hex digits) and `verify_native`, the difference `verify_<kind>_delta`.
contract SdkGasVerifyTest is SdkGasRows, UARegistryBase {
    string internal sj;
    SdkGasForwarder internal fwd;
    SdkGasMeter internal meter;

    function setUp() public override {
        super.setUp();
        sj = vm.readFile("../vectors/ua/signatures.json");
        address[8] memory v = [
            address(new WebAuthnP256Verifier()),
            address(new P256Verifier()),
            address(new Ed25519Verifier()),
            address(new Bip340Verifier()),
            address(new SchnorrBn254Verifier()),
            address(new SchnorrBls12381Verifier()),
            address(new BlsMinSigBls12381Verifier()),
            address(new BlsMinSigBn254Verifier())
        ];
        UARegistry.KindConfig[] memory c = new UARegistry.KindConfig[](10);
        for (uint256 i; i < 8; ++i) {
            c[i] = UARegistry.KindConfig(KINDS[i], v[i], _cap(KINDS[i]), false, 0);
        }
        c[8] = UARegistry.KindConfig(0x0108, address(new Secp256k1Verifier()), 50_000, false, 0);
        // the Zether UA kind (owner 2026-11-19, P1): Schnorr under the Zether tag, `UALedgerBase`'s cap
        c[9] = UARegistry.KindConfig(0x0141, address(new ZetherSchnorrBls12381Verifier()), 70_000, false, 0);
        // G4: the registry as a deploy configures it (`SdkGasDeploy`), these verifiers kept (the PQ precompile stand-ins);
        // the forwarder reads its `SmartKeyAccount` clone hash, as the token's pipeline does
        _sgSkaSetup(chainUidA);
        _sgDeployRegistry(REG_A, chainUidA, _withPq(c));
        reg = UARegistry(REG_A);
        fwd = new SdkGasForwarder(reg);
        meter = new SdkGasMeter();
    }

    /// The PQ kinds on the paths the registry executes (owner 2026-11-19, item 6): ML-DSA-44 / -65 / -87 on their
    /// precompiles at the SCaaS testnet's addresses, each a `GasBurner` at the calibrated price (111,712 / 151,712 / 203,712,
    /// CTR-PQZ-0011 calibration-raise 2026-12-13; + 6 for the one message word, less 2,900: the stand-in is a cold account, a precompile a warm one), the verifier's
    /// probe answered by mocks first; SLH-DSA-128s and FN-DSA-512 / -1024 on their pure-Solidity verifiers (no precompile
    /// for them exists). Caps: `DeployBase`'s (the precompile path 250,000).
    function _withPq(UARegistry.KindConfig[] memory b) internal returns (UARegistry.KindConfig[] memory c) {
        c = new UARegistry.KindConfig[](b.length + 6);
        for (uint256 i; i < b.length; ++i) {
            c[i] = b[i];
        }
        uint16[3] memory ml = [uint16(0x0130), 0x0131, 0x0134];
        uint256[3] memory len = [uint256(1312 + 2420), 1952 + 3309, 2592 + 4627];
        uint256[3] memory price = [uint256(111_712), 151_712, 203_712];
        for (uint256 i; i < 3; ++i) {
            address at = address(uint160(0x5caa0012 + i));
            (bytes memory valid, bytes memory invalid) = (new bytes(len[i] + 32), new bytes(len[i] + 32));
            valid[0] = 0x01;
            vm.mockCall(at, bytes(""), abi.encode(uint256(1)));
            vm.mockCall(at, invalid, abi.encode(uint256(0)));
            MldsaVerifier v = new MldsaVerifier(ml[i], at, valid, invalid, PqUA.probeGas(ml[i], 250_000));
            assertEq(v.PRECOMPILE(), at, "the precompile path");
            c[b.length + i] = UARegistry.KindConfig(ml[i], address(v), 250_000, false, 0);
        }
        vm.clearMockedCalls();
        for (uint256 i; i < 3; ++i) {
            vm.etch(address(uint160(0x5caa0012 + i)), address(new GasBurner(price[i] + 6 - 2_900)).code);
        }
        c[b.length + 3] = UARegistry.KindConfig(0x0133, address(new SlhdsaVerifier()), 1_400_000, false, 0);
        c[b.length + 4] = UARegistry.KindConfig(
            0x0132, address(new FndsaVerifier(0x0132, address(0), "", "", 0)), 2_500_000, false, 0
        );
        c[b.length + 5] = UARegistry.KindConfig(
            0x0135, address(new FndsaVerifier(0x0135, address(0), "", "", 0)), 5_250_000, false, 0
        );
    }

    function _d(uint256 i, string memory f) internal pure returns (string memory) {
        return string.concat(".derived[", vm.toString(i), "].", f);
    }

    function _hex4(uint16 k) internal pure returns (string memory s) {
        bytes memory h = "0123456789abcdef";
        s = string(abi.encodePacked("0x", h[k >> 12], h[(k >> 8) & 15], h[(k >> 4) & 15], h[k & 15]));
    }

    /// The gas of `fwd`'s `check` inside the meter's call: the native key's `check` is too small for its own transaction to
    /// clear EIP-7976's calldata floor (its total sat on it), so both sides of the difference are metered alike; the
    /// meter's call overhead cancels, its copy of a longer signature counts against the kind (an upper bound).
    function _metered(string memory key, bytes memory cd) internal returns (uint256 g) {
        vm.prank(SG_RELAYER);
        g = meter.run(address(fwd), cd);
        Vm.Gas memory used = vm.lastFrameGas();
        assertEq(used.gasStateUsed, 0, "a check writes nothing");
        _pin(key, g);
    }

    /// The native key's check (the reference) and its signature's calldata (ruling 2: `verify_native_sig_bytes`).
    function _native() internal returns (uint256 n) {
        bytes32 dg = keccak256("sdk-gas-verify");
        uint256 pk = 0xA11CE;
        IUARegistry.UASig memory a;
        a.signature = _ecdsa(pk, dg);
        bytes32 native = bytes32(uint256(uint160(vm.addr(pk))));
        n = _metered("verify_native", _cd(native, dg, a));
        _sigBytes("verify_native", native, dg, a);
    }

    function _cd(bytes32 ua, bytes32 dg, IUARegistry.UASig memory a) internal pure returns (bytes memory) {
        return abi.encodeCall(SdkGasForwarder.check, (ua, UAKinds.PURPOSE_METATX, dg, a));
    }

    /// Ruling 2 (owner 2026-11-19): the signature's length in calldata, `<key>_sig_bytes`: the call with the signer's
    /// `UASig` less the call with an empty one (the operation the SDK quotes, built with an empty signature).
    function _sigBytes(string memory key, bytes32 ua, bytes32 dg, IUARegistry.UASig memory a) internal {
        IUARegistry.UASig memory none;
        _pin(string.concat(key, "_sig_bytes"), _cd(ua, dg, a).length - _cd(ua, dg, none).length);
    }

    /// `j`'s longest `metatx` signature row in `sigs[]` of row prefix `r` (owner 2026-11-19, A5: a variable-length signature
    /// at its longest, WebAuthn's clientDataJSON; of equal lengths the first).
    function _metatxRow(string memory j, string memory r) internal view returns (string memory best) {
        uint256 n;
        for (uint256 s; vm.keyExistsJson(j, string.concat(r, "sigs[", vm.toString(s), "]")); ++s) {
            string memory p = string.concat(r, "sigs[", vm.toString(s), "].");
            if (keccak256(bytes(vm.parseJsonString(j, string.concat(p, "purpose")))) != keccak256("metatx")) continue;
            uint256 len = vm.parseJsonBytes(j, string.concat(p, "sig")).length;
            if (len > n) (n, best) = (len, p);
        }
        require(n != 0, "a metatx signature");
    }

    /// One derived kind's row: its check of the vector signature, the difference to the native key's plus `worst` (what
    /// the kind's worst case adds over the vector, A5), its sig bytes.
    function _row(uint16 kind, bytes32 ua, bytes32 dg, IUARegistry.UASig memory u, uint256 n, uint256 worst) internal {
        string memory key = string.concat("verify_", _hex4(kind));
        _pin(string.concat(key, "_delta"), _metered(key, _cd(ua, dg, u)) - n + worst); // the verify row's figure
        _sigBytes(key, ua, dg, u);
    }

    /// A5 (owner 2026-11-19): what SLH-DSA-128s's forced worst case adds over the vector `sig` of key `pk` on `uaMsg`, both
    /// paths metered alike (`SdkGasSlh`), pinned as `verify_0x0133_worst_extra`.
    function _slhWorst(bytes memory pk, bytes32 uaMsg, bytes memory sig) internal returns (uint256 extra) {
        SdkGasSlh slh = new SdkGasSlh();
        bytes memory mp = PqUA.emptyContext(PqUA.pqMessage(keccak256("scaas.ua.slhdsa128s.v1"), uaMsg));
        uint256 same = meter.run(address(slh), abi.encodeCall(SdkGasSlh.run, (pk, mp, sig, false)));
        uint256 worst = meter.run(address(slh), abi.encodeCall(SdkGasSlh.run, (pk, mp, sig, true)));
        assertGt(worst, same, "the forced case does more work");
        extra = worst - same;
        _pin("verify_0x0133_worst_extra", extra);
    }

    function _rev(uint256 v) internal pure returns (uint256 r) {
        for (uint256 i; i < 32; ++i) {
            r = (r << 8) | ((v >> (8 * i)) & 0xff);
        }
    }

    /// Owner 2026-11-19 (ruling 2 of the sampled check, case (a)): ed25519's verify gas depends on the data only through
    /// `Ed25519._straus`, which adds a point for every nonzero 4-bit window of `S` and of `k = SHA-512(R ‖ A ‖ M) mod L`
    /// (MODEXP and SHA-512 cost the same for every 32-byte message). The most work: every window 0-62 of both nonzero (a
    /// window 63 cannot be nonzero without zeroing windows 31-62, as both are below L < 2^253). Forced here: `S` with every
    /// window 1, and `R` ground until `k` has every window nonzero; the call returns false only at the final compare, after
    /// the full work. The key's own branches (the square root of -1, the parity flip) are the worst of eight keys. Pinned as
    /// `verify_0x0102_worst_extra`: the forced run less the vector's, both metered alike.
    function _edWorst(bytes memory pk, bytes32 m, bytes memory sig) internal returns (uint256 extra) {
        address v = address(new Ed25519Verifier());
        uint256 sv;
        for (uint256 i; i < 63; ++i) {
            sv |= 1 << (4 * i);
        }
        uint256 same = meter.run(v, abi.encodeCall(Ed25519Verifier.verify, (pk, m, sig)));
        uint256 worst;
        for (uint256 key; key < 8; ++key) {
            bytes memory a = key == 0 ? pk : abi.encodePacked(vm.publicKeyEd25519(keccak256(abi.encode("sg-ed", key))));
            bytes memory forced = abi.encodePacked(_edR(a, m, key), bytes32(_rev(sv)));
            uint256 g = meter.run(v, abi.encodeCall(Ed25519Verifier.verify, (a, m, forced)));
            if (g > worst) worst = g;
        }
        assertGt(worst, same, "the forced case does more work");
        extra = worst - same;
        _pin("verify_0x0102_worst_extra", extra);
    }

    /// An `R` for key `a` and message `m` whose `k = SHA-512(R ‖ A ‖ M) mod L` has every window 0-62 nonzero.
    function _edR(bytes memory a, bytes32 m, uint256 key) internal pure returns (bytes32 r) {
        uint256 r256 = (type(uint256).max % Ed25519.L + 1) % Ed25519.L; // 2^256 mod L
        for (uint256 j;; ++j) {
            r = keccak256(abi.encode("sg-ed-r", key, j));
            if (_fullWindows(_edK(r, a, m, r256))) return r;
        }
    }

    function _edK(bytes32 r, bytes memory a, bytes32 m, uint256 r256) internal pure returns (uint256) {
        (bytes32 hi, bytes32 lo) = Sha512.hash(abi.encodePacked(r, a, m));
        return addmod(mulmod(_rev(uint256(lo)), r256, Ed25519.L), _rev(uint256(hi)), Ed25519.L);
    }

    function _fullWindows(uint256 k) internal pure returns (bool) {
        for (uint256 i; i < 63; ++i) {
            if ((k >> (4 * i)) & 15 == 0) return false;
        }
        return true;
    }

    /// Owner 2026-11-19 (ruling 2 of the sampled check, case (b)): FN-DSA's verify gas depends on the data without a bound:
    /// `HashToPoint` rejection-samples SHAKE256 output (one more Keccak-f block when a salt's draws are rejected more often;
    /// no number of blocks is impossible), and the compressed `s2` decodes in a data-dependent loop. Measured as the most
    /// expensive of 64 signatures: the vector's with its 40-byte salt replaced by `keccak256("sg-fn", kind, j)` (40 bytes),
    /// each run to the final norm check (full work, false at the end), less the vector's own; pinned as
    /// `verify_<kind>_varied_extra`. The row's `margin` (the input list) is added on top.
    function _fnVaried(uint16 kind, bytes memory pk, bytes32 m, bytes memory sig) internal returns (uint256 extra) {
        address v = address(new FndsaVerifier(kind, address(0), "", "", 0));
        uint256 same = meter.run(v, abi.encodeCall(FndsaVerifier.verify, (pk, m, sig)));
        uint256 worst = _fnMost(v, kind, pk, m, sig, "sg-fn");
        extra = worst > same ? worst - same : 0;
        _pin(string.concat("verify_", _hex4(kind), "_varied_extra"), extra);
        // the safety check (owner 2026-11-19): 64 further salts, never above the row with its margin
        // (`scaas-sdk` holds `verify_<kind>_safety_extra` to it)
        worst = _fnMost(v, kind, pk, m, sig, "sg-fn-safety");
        _pin(string.concat("verify_", _hex4(kind), "_safety_extra"), worst > same ? worst - same : 0);
    }

    /// The most expensive of 64 runs of the vector `sig` with its salt replaced by `keccak256(seed, kind, j)` (40 bytes).
    function _fnMost(address v, uint16 kind, bytes memory pk, bytes32 m, bytes memory sig, string memory seed)
        internal
        returns (uint256 worst)
    {
        for (uint256 j; j < 64; ++j) {
            bytes memory s = bytes.concat(sig);
            bytes memory salt = abi.encodePacked(keccak256(abi.encode(seed, kind, j)), bytes8(keccak256(abi.encode(j))));
            for (uint256 i; i < 40; ++i) {
                s[1 + i] = salt[i];
            }
            uint256 g = meter.run(v, abi.encodeCall(FndsaVerifier.verify, (pk, m, s)));
            if (g > worst) worst = g;
        }
    }

    /// What a PQ kind's worst case adds over its vector: SLH-DSA forced (A5), FN-DSA the most of 64 salts (ruling 2 (b)).
    function _pqWorst(uint16 kind, bytes memory pk, bytes32 m, bytes memory sig) internal returns (uint256) {
        if (kind == 0x0133) return _slhWorst(pk, m, sig);
        if (kind == 0x0132 || kind == 0x0135) return _fnVaried(kind, pk, m, sig);
        return 0;
    }

    /// ua-rs's cap on a WebAuthn assertion (`WEBAUTHN_MAX_ASSERTION`, owner 2026-11-19, G3): authenticatorData and
    /// clientDataJSON together at most 1,024 bytes; the chains take any length.
    uint256 internal constant SG_WA_CAP = 1_024;

    /// Q2 (owner 2026-11-19): `0x0100`'s verify gas grows with clientDataJSON, so its row is measured at the cap.
    /// The worst case there (`WebAuthnClientData.parse`): the origin, scanned byte by byte up to its closing quote, as long as
    /// the cap leaves (`prefix ‖ origin ‖ "}`, the L2 form); the vector key's own authenticatorData (37 bytes), signed by its
    /// vector secret over `message` (the challenge), low-s. Beside it, pinned for the record and not in the row, ua-rs's
    /// cap vector's shape (`smartcontracts/vectors/ua/sign.json` `webauthn.accepted`, the row at the cap: a 21-byte origin,
    /// `crossOrigin` false, then a filler member): `verify_0x0100_cap_row` and `verify_0x0100_origin_extra`, what the long
    /// origin adds over it; and `verify_0x0100_vector`, the longest vector's check.
    function _waCap(uint256 sk, bytes32 message, bytes memory vsig, bytes memory k)
        internal
        returns (bytes memory sig)
    {
        (bytes memory ad,,,) = abi.decode(vsig, (bytes, bytes, bytes32, bytes32));
        sig = _waSign(sk, ad, _waClientData(message, ad.length, ""));
        bytes memory rowShape = _waSign(sk, ad, _waClientData(message, ad.length, "https://scaas.example"));
        address v = address(new WebAuthnP256Verifier());
        uint256 shape = _waMeter(v, k, message, rowShape);
        _pin("verify_0x0100_cap_row", shape);
        _pin("verify_0x0100_origin_extra", _waMeter(v, k, message, sig) - shape);
        _pin("verify_0x0100_vector", _waMeter(v, k, message, vsig));
    }

    /// A clientDataJSON for challenge `m` filling the cap beside `adLen` bytes of authenticatorData: with `origin` empty, an
    /// origin of `x` as long as the cap leaves (`prefix ‖ origin ‖ "}`); else that origin, `crossOrigin` false and a filler
    /// member of `x` (the cap vector's shape).
    function _waClientData(bytes32 m, uint256 adLen, bytes memory origin) internal pure returns (bytes memory cd) {
        cd = abi.encodePacked(
            '{"type":"webauthn.get","challenge":"', Base64.encodeURL(abi.encodePacked(m)), '","origin":"', origin
        );
        if (origin.length != 0) cd = abi.encodePacked(cd, '","crossOrigin":false,"other_keys_can_be_added_here":"');
        uint256 fill = SG_WA_CAP - adLen - cd.length - 2;
        bytes memory x = new bytes(fill);
        for (uint256 i; i < fill; ++i) {
            x[i] = "x";
        }
        cd = abi.encodePacked(cd, x, '"}');
    }

    /// The verifier's `verify` of `sig`, metered (it must accept).
    function _waMeter(address v, bytes memory k, bytes32 m, bytes memory sig) internal returns (uint256 g) {
        assertTrue(WebAuthnP256Verifier(v).verify(k, m, sig), "an accepted assertion");
        g = meter.run(v, abi.encodeCall(WebAuthnP256Verifier.verify, (k, m, sig)));
    }

    /// The canonical WebAuthn assertion `abi.encode(authData, clientDataJSON, r, s)` by P-256 secret `sk`, low-s.
    function _waSign(uint256 sk, bytes memory ad, bytes memory cd) internal pure returns (bytes memory) {
        assertEq(ad.length + cd.length, SG_WA_CAP, "at the cap");
        (bytes32 r, bytes32 s_) = vm.signP256(sk, sha256(abi.encodePacked(ad, sha256(cd))));
        uint256 n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551; // the P-256 group order
        if (uint256(s_) > n / 2) s_ = bytes32(n - uint256(s_));
        return abi.encode(ad, cd, r, s_);
    }

    function test_sdkGas_verify() public {
        uint256 n = _native();
        uint256 rows;
        for (uint256 i; vm.keyExistsJson(sj, string.concat(".derived[", vm.toString(i), "]")); ++i) {
            uint16 kind = uint16(vm.parseJsonUint(sj, _d(i, "kind")));
            // 0x0141 (owner 2026-11-19, P1): a Zether UA signs its own operations (e.g. the multi-recipient proof's UA
            // signature); its cost is the BLS12-381 G1MSM of three points and fixed-size hashes: no data dependence
            if (kind > 0x0108 && kind != 0x0141) continue;
            bytes memory k = vm.parseJsonBytes(sj, _d(i, "keyData"));
            bytes32 ua = vm.parseJsonBytes32(sj, _d(i, "ua"));
            UACall.register(reg, kind, k, _none(), vm.parseJsonBytes(sj, _d(i, "pop.sig")), "");
            string memory row = _metatxRow(sj, string.concat(".derived[", vm.toString(i), "]."));
            // a stored kind (the Zether one) signs with empty key data, as `scaas-ua` sends it
            bytes memory sig = vm.parseJsonBytes(sj, string.concat(row, "sig"));
            // Q2 (owner 2026-11-19): WebAuthn at ua-rs's cap, its worst case (`_waCap`), instead of the longest vector
            if (kind == 0x0100) {
                sig = _waCap(
                    vm.parseJsonUint(sj, _d(i, "secret")),
                    vm.parseJsonBytes32(sj, string.concat(row, "message")),
                    sig,
                    k
                );
            }
            IUARegistry.UASig memory u = UACall.auth(ua, abi.encode(kind == 0x0141 ? bytes("") : k, sig));
            uint256 worst = kind == 0x0102
                ? _edWorst(
                    k,
                    vm.parseJsonBytes32(sj, string.concat(row, "message")),
                    vm.parseJsonBytes(sj, string.concat(row, "sig"))
                )
                : 0;
            _row(kind, ua, vm.parseJsonBytes32(sj, string.concat(row, "digest")), u, n, worst);
            ++rows;
        }
        assertEq(rows, 10, "0x0100 - 0x0108, 0x0141");
    }

    /// The PQ kinds 0x0130-0x0135 (item 6) on `smartcontracts/vectors/ua/pq_signatures.json` (context A): each registered
    /// with its vector PoP, its `metatx` signature checked with an empty `keyData` (a stored kind's `UASig`, as `scaas-ua`
    /// sends it).
    function test_sdkGas_verifyPq() public {
        string memory pj = vm.readFile("../vectors/ua/pq_signatures.json");
        uint256 n = _native();
        uint256 rows;
        for (uint256 i; vm.keyExistsJson(pj, string.concat(".kinds[", vm.toString(i), "]")); ++i) {
            string memory r = string.concat(".kinds[", vm.toString(i), "].");
            uint16 kind = uint16(vm.parseJsonUint(pj, string.concat(r, "kind")));
            bytes32 ua = vm.parseJsonBytes32(pj, string.concat(r, "ua"));
            bytes memory pk = vm.parseJsonBytes(pj, string.concat(r, "keyData"));
            assertEq(
                UACall.register(reg, kind, pk, _none(), vm.parseJsonBytes(pj, string.concat(r, "pop.sig")), ""), ua
            );
            string memory row = _metatxRow(pj, r);
            IUARegistry.UASig memory u;
            u.signature = vm.parseJsonBytes(pj, string.concat(row, "sig"));
            uint256 worst = _pqWorst(kind, pk, vm.parseJsonBytes32(pj, string.concat(row, "message")), u.signature);
            _row(kind, ua, vm.parseJsonBytes32(pj, string.concat(row, "digest")), u, n, worst);
            ++rows;
        }
        assertEq(rows, 6, "0x0130 - 0x0135");
    }

    /// The ML-DSA kinds where the chain has no precompile (ARCH-POS-0018): the deploy's software verifier on the registry's
    /// cached expanded key, the parts cold, at `DeployBase`'s caps. The registry accepts them no other way: a key whose parts
    /// are not all stored is refused (`UAKeyNotCached`, CTR-UA-0023). Same registration, signature and forwarder as
    /// `test_sdkGas_verifyPq`; keys `verify_<kind>_cache` (metered) and `_cache_delta`, the check less the native key's plus
    /// `_mldsaVaried`; `_uncached_delta`, the reader's figure: the same with the vector's check from the FIPS key itself
    /// (`MldsaVerifier.verify`) in the cached one's place, no registry's; the signature's bytes are `verify_<kind>_sig_bytes`.
    function test_sdkGas_verifyMldsaCache() public {
        string memory pj = vm.readFile("../vectors/ua/pq_signatures.json");
        uint256 n = _native();
        uint16[3] memory ml = [uint16(0x0130), 0x0131, 0x0134];
        uint64[3] memory cap = [uint64(4_250_000), 5_950_000, 8_850_000]; // CAP_MLDSA44, CAP_MLDSA65, CAP_MLDSA87
        UARegistry.KindConfig[] memory c = new UARegistry.KindConfig[](3);
        for (uint256 i; i < 3; ++i) {
            c[i] = UARegistry.KindConfig(
                ml[i], address(new MldsaVerifier(ml[i], address(0), "", "", 0)), cap[i], false, 0
            );
        }
        reg = UARegistry(address(0x5CA50F7));
        _sgDeployRegistry(address(reg), chainUidA, c);
        fwd = new SdkGasForwarder(reg);
        uint256 rows;
        for (uint256 i; vm.keyExistsJson(pj, string.concat(".kinds[", vm.toString(i), "]")); ++i) {
            string memory r = string.concat(".kinds[", vm.toString(i), "].");
            uint16 kind = uint16(vm.parseJsonUint(pj, string.concat(r, "kind")));
            if (PqUA.mldsaParts(kind) == 0) continue;
            _mldsaRow(pj, r, kind, n);
            ++rows;
        }
        assertEq(rows, 3, "0x0130, 0x0131, 0x0134");
    }

    /// One ML-DSA kind's cached row, from its vectors at `r` of `pj`; `n` the native key's check.
    function _mldsaRow(string memory pj, string memory r, uint16 kind, uint256 n) internal {
        bytes32 ua = _mldsaRegister(pj, r, kind);
        string memory row = _metatxRow(pj, r);
        string memory key = string.concat("verify_", _hex4(kind), "_cache");
        IUARegistry.UASig memory u;
        u.signature = vm.parseJsonBytes(pj, string.concat(row, "sig"));
        n = _metered(key, _cd(ua, vm.parseJsonBytes32(pj, string.concat(row, "digest")), u)) - n;
        bytes32 m = vm.parseJsonBytes32(pj, string.concat(row, "message"));
        uint256 whole = n + _mldsaFips(vm.parseJsonBytes(pj, string.concat(r, "keyData")), kind, ua, m, u.signature);
        n += _mldsaVaried(key, vm.parseJsonString(pj, string.concat(r, "name")), kind, ua, m, u.signature);
        _pin(string.concat(key, "_delta"), n);
        _pin(string.concat("verify_", _hex4(kind), "_uncached_delta"), whole);
    }

    /// What the check of `sig` from the FIPS key `pk` costs over the one on `ua`'s cached parts, both by the verifier itself.
    function _mldsaFips(bytes memory pk, uint16 kind, bytes32 ua, bytes32 m, bytes memory sig)
        internal
        returns (uint256)
    {
        address v = reg.verifierOf(kind);
        bytes memory chunks = _mldsaChunks(kind, ua);
        assertTrue(MldsaVerifier(v).verify(pk, m, sig), "the vector accepted uncached");
        return meter.run(v, abi.encodeCall(MldsaVerifier.verify, (pk, m, sig)))
            - meter.run(v, abi.encodeCall(MldsaVerifier.verifyCached, (chunks, m, sig)));
    }

    /// The pointers of `ua`'s parts as the registry hands them on.
    function _mldsaChunks(uint16 kind, bytes32 ua) internal view returns (bytes memory chunks) {
        address[3] memory ptr = reg.expandedKeyOf(ua);
        for (uint256 p; p < PqUA.mldsaParts(kind); ++p) {
            chunks = bytes.concat(chunks, bytes20(ptr[p]));
        }
    }

    /// Every part of the key stored, then its registration.
    function _mldsaRegister(string memory pj, string memory r, uint16 kind) internal returns (bytes32 ua) {
        bytes memory pk = vm.parseJsonBytes(pj, string.concat(r, "keyData"));
        for (uint256 p; p < PqUA.mldsaParts(kind); ++p) {
            ua = reg.cacheExpandedKey(kind, pk, p);
        }
        assertEq(UACall.register(reg, kind, pk, _none(), vm.parseJsonBytes(pj, string.concat(r, "pop.sig")), ""), ua);
    }

    /// What the dearest input adds over the vector `sig` on `ua`'s cached parts: the most expensive of the signature with exactly
    /// omega hints (`mldsa_cache.json`, accepted) and of 64 runs of the vector with its challenge seed replaced, each run to the
    /// final comparison (full work, false at the end); pinned `<key>_varied_extra`. `_safety_extra`: 64 further seeds, held to
    /// the row with its margin as FN-DSA's (`_fnVaried`).
    function _mldsaVaried(string memory key, string memory name, uint16 kind, bytes32 ua, bytes32 m, bytes memory sig)
        internal
        returns (uint256 extra)
    {
        MldsaVerifier v = MldsaVerifier(reg.verifierOf(kind));
        bytes memory chunks = _mldsaChunks(kind, ua);
        assertTrue(v.verifyCached(chunks, m, sig), "the vector accepted");
        uint256 same = meter.run(address(v), abi.encodeCall(MldsaVerifier.verifyCached, (chunks, m, sig)));
        uint256 worst = _mldsaMost(v, chunks, m, sig, "sg-mldsa");
        uint256 hinted = _mldsaHinted(v, string.concat(".levels.", name, "."));
        if (hinted > worst) worst = hinted;
        extra = worst > same ? worst - same : 0;
        _pin(string.concat(key, "_varied_extra"), extra);
        worst = _mldsaMost(v, chunks, m, sig, "sg-mldsa-safety");
        _pin(string.concat(key, "_safety_extra"), worst > same ? worst - same : 0);
    }

    /// The most expensive of 64 runs of `sig` with the first 32 bytes of its challenge seed replaced by `keccak256(seed, j)`.
    function _mldsaMost(MldsaVerifier v, bytes memory chunks, bytes32 m, bytes memory sig, string memory seed)
        internal
        returns (uint256 worst)
    {
        for (uint256 j; j < 64; ++j) {
            bytes memory s = bytes.concat(sig);
            bytes32 c = keccak256(abi.encode(seed, j));
            assembly ("memory-safe") {
                mstore(add(s, 32), c)
            }
            uint256 g = meter.run(address(v), abi.encodeCall(MldsaVerifier.verifyCached, (chunks, m, s)));
            if (g > worst) worst = g;
        }
    }

    /// The check of level `lv`'s accepted signature with exactly omega hints, its key's parts made here.
    function _mldsaHinted(MldsaVerifier v, string memory lv) internal returns (uint256) {
        string memory mc = vm.readFile("../vectors/ua/mldsa_cache.json");
        bytes memory pk = vm.parseJsonBytes(mc, string.concat(lv, "keys[0].pk"));
        bytes memory chunks;
        for (uint256 p; p < v.expandedKeyParts(); ++p) {
            address ptr = address(uint160(0x5CAC4E00) + uint160(p));
            vm.etch(ptr, bytes.concat(hex"00", v.expandedKeyPart(pk, p)));
            chunks = bytes.concat(chunks, bytes20(ptr));
        }
        bytes32 m = vm.parseJsonBytes32(mc, string.concat(lv, "omega_row.ua_msg"));
        bytes memory sig = vm.parseJsonBytes(mc, string.concat(lv, "omega_row.sig"));
        assertTrue(v.verifyCached(chunks, m, sig), "the omega row accepted");
        return meter.run(address(v), abi.encodeCall(MldsaVerifier.verifyCached, (chunks, m, sig)));
    }

    /// The P-256 kinds where the chain has no 0x100 (NET-EVM: optional; ARCH-POS-0018): the same verifiers, whose probe finds none,
    /// on OpenZeppelin's Solidity check, at the deploy's caps. Keys `verify_<kind>_solidity` (metered) and `_solidity_delta`, the check
    /// less the native key's plus what the dearest accepted one adds: for `p256` `_p256Worst`; for WebAuthn, whose client data costs gas
    /// a byte, the rest of the kind's cap (`_waRest`).
    function test_sdkGas_verifyP256Solidity() public {
        uint256 n = _native();
        vm.mockCall(address(0x100), bytes(""), bytes(""));
        UARegistry.KindConfig[] memory c = new UARegistry.KindConfig[](2);
        c[0] = UARegistry.KindConfig(0x0100, address(new WebAuthnP256Verifier()), 400_000, false, 0);
        c[1] = UARegistry.KindConfig(0x0101, address(new P256Verifier()), 400_000, false, 0);
        vm.clearMockedCalls();
        for (uint256 i; i < 2; ++i) {
            assertFalse(P256Verifier(c[i].verifier).PRECOMPILE(), "the Solidity path");
        }
        reg = UARegistry(address(0x5CA50F8));
        _sgDeployRegistry(address(reg), chainUidA, c);
        fwd = new SdkGasForwarder(reg);
        uint256 rows;
        for (uint256 i; vm.keyExistsJson(sj, string.concat(".derived[", vm.toString(i), "]")); ++i) {
            uint16 kind = uint16(vm.parseJsonUint(sj, _d(i, "kind")));
            if (kind > 0x0101) continue;
            _p256Row(i, kind, n);
            ++rows;
        }
        assertEq(rows, 2, "0x0100, 0x0101");
    }

    function _p256Row(uint256 i, uint16 kind, uint256 n) internal {
        bytes memory k = vm.parseJsonBytes(sj, _d(i, "keyData"));
        bytes32 ua = vm.parseJsonBytes32(sj, _d(i, "ua"));
        UACall.register(reg, kind, k, _none(), vm.parseJsonBytes(sj, _d(i, "pop.sig")), "");
        string memory row = _metatxRow(sj, string.concat(".derived[", vm.toString(i), "]."));
        bytes memory sig = vm.parseJsonBytes(sj, string.concat(row, "sig"));
        bytes32 h = sha256(abi.encodePacked(vm.parseJsonBytes32(sj, string.concat(row, "message"))));
        if (kind == 0x0100) {
            (bytes memory ad,,,) = abi.decode(sig, (bytes, bytes, bytes32, bytes32));
            bytes memory cd = _waClientData(
                vm.parseJsonBytes32(sj, string.concat(row, "message")), ad.length, "https://scaas.example"
            );
            sig = _waSign(vm.parseJsonUint(sj, _d(i, "secret")), ad, cd);
            h = sha256(abi.encodePacked(ad, sha256(cd)));
        }
        IUARegistry.UASig memory u = UACall.auth(ua, abi.encode(k, sig));
        string memory key = string.concat("verify_", _hex4(kind), "_solidity");
        n = _metered(key, _cd(ua, vm.parseJsonBytes32(sj, string.concat(row, "digest")), u)) - n;
        address v = reg.verifierOf(kind);
        if (kind == 0x0100) {
            n += _waRest(v, k, vm.parseJsonBytes32(sj, string.concat(row, "message")), sig);
        } else {
            uint256 extra = _p256Worst(key, h, k, sig);
            bytes memory cd =
                abi.encodeCall(P256Verifier.verify, (k, vm.parseJsonBytes32(sj, string.concat(row, "message")), sig));
            assertLt(meter.run(v, cd) + extra, 400_000, "the dearest check fits the kind's cap");
            n += extra;
        }
        _pin(string.concat(key, "_delta"), n);
    }

    /// What the kind's cap leaves over the check of `sig`, an assertion of ua-rs's longest size (every copy of it counted) whose client
    /// data is cheap to parse: the registry gives the verifier 400,000 and refuses above. The worst case of the precompile's row, an
    /// origin of the whole size (`_waCap`), is above it here. Pinned `verify_0x0100_solidity_cap_extra`.
    function _waRest(address v, bytes memory k, bytes32 m, bytes memory sig) internal returns (uint256 extra) {
        (bytes memory ad,,,) = abi.decode(sig, (bytes, bytes, bytes32, bytes32));
        uint256 sk = vm.parseJsonUint(sj, _d(0, "secret"));
        assertEq(vm.parseJsonUint(sj, _d(0, "kind")), 0x0100, "the vector's key");
        assertGt(_waMeter(v, k, m, _waSign(sk, ad, _waClientData(m, ad.length, ""))), 400_000, "over the cap");
        extra = 400_000 - _waMeter(v, k, m, sig);
        _pin("verify_0x0100_solidity_cap_extra", extra);
    }

    /// What the most work adds over `sig`'s: the double multiplication adds a point for every 2-bit window where `h / s` or `r / s` is
    /// not 0, so at most 128; forced by s = 1 and every window of h and r 1 (false at the end, after the full work). Pinned
    /// `<key>_worst_extra`.
    function _p256Worst(string memory key, bytes32 h, bytes memory k, bytes memory sig)
        internal
        returns (uint256 extra)
    {
        address v = address(new SdkGasP256());
        (bytes32 x, bytes32 y) = abi.decode(k, (bytes32, bytes32));
        (bytes32 r, bytes32 s) = (bytes32(0), bytes32(0));
        if (sig.length == 64) (r, s) = abi.decode(sig, (bytes32, bytes32));
        else (,, r, s) = abi.decode(sig, (bytes, bytes, bytes32, bytes32));
        assertTrue(SdkGasP256(v).run(h, r, s, x, y), "the row's own signature");
        uint256 same = meter.run(v, abi.encodeCall(SdkGasP256.run, (h, r, s, x, y)));
        bytes32 ones = bytes32(type(uint256).max / 3);
        extra = meter.run(v, abi.encodeCall(SdkGasP256.run, (ones, ones, bytes32(uint256(1)), x, y))) - same;
        _pin(string.concat(key, "_worst_extra"), extra);
    }

    // --- bls12381-multi (0x0121), plan Task 16 (spec 2026-11-19-bls12381-multi §8.4, owner ruling R2-Q2 / I1) ---

    uint256[4] internal SG_BLS_N = [uint256(2), 16, 32, 64];

    /// A group of `n` members (unit weights, `sk` from `seed`) at threshold `t`.
    function _blsGroup(uint256 n, uint16 t, uint256 seed) internal view returns (BlsMultiKit.Group memory) {
        uint256[] memory sks = new uint256[](n);
        uint16[] memory w = new uint16[](n);
        for (uint256 i; i < n; ++i) {
            sks[i] = uint256(keccak256(abi.encode("sg-bls", seed, i)))
                % 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
            w[i] = 1;
        }
        return BlsMultiKit.group(sks, w, t);
    }

    /// `registerBlsMulti(key, none, pop, "")` of group `g`, its PoP made here (all members).
    function _blsRegisterCd(BlsMultiKit.Group memory g) internal view returns (bytes memory) {
        IUARegistry.BlsMultiKey memory key;
        (bytes[] memory keys, uint16[] memory weights) = BlsMultiKit.members(g);
        key.aggKey = BlsMultiKit._cut(g.d, 0, 256);
        key.threshold = uint16(bytes2(BlsMultiKit._cut(g.d, 256, 2)));
        key.members = new IUARegistry.BlsMultiMember[](keys.length);
        for (uint256 i; i < keys.length; ++i) {
            key.members[i] = IUARegistry.BlsMultiMember(keys[i], weights[i]);
        }
        return abi.encodeCall(
            IUARegistry.registerBlsMulti, (key, _none(), BlsMultiKit.pop(g, BlsMultiKit.popMsg(g.ua)), bytes(""))
        );
    }

    /// Owner ruling 2026-11-19 (plan Task 16; was a plan choice): the line of a counted row from its n = 2 and
    /// n = 64 points, `per_item = ⌈(g(64) − g(2)) / 62⌉` (the worst over `g`'s rows), `gas = g(2) − 2·per_item`, checked
    /// at or above all four points. Controller call (owner auto-run 2026-11-19): where a point lies above that line (the
    /// verify row at n = 16, by 304 gas), the row's gas is raised to the largest `g(n) − per_item·n`, the slope kept; the
    /// line then stays within 1,000 gas of the n = 64 point (asserted).
    function _blsFit(uint256[4][] memory g) internal view returns (uint256 s, uint256[] memory b) {
        for (uint256 r; r < g.length; ++r) {
            uint256 c = (g[r][3] - g[r][0] + 61) / 62;
            if (c > s) s = c;
        }
        b = new uint256[](g.length);
        for (uint256 r; r < g.length; ++r) {
            b[r] = g[r][0] - 2 * s;
            for (uint256 i; i < 4; ++i) {
                if (g[r][i] - s * SG_BLS_N[i] > b[r]) b[r] = g[r][i] - s * SG_BLS_N[i];
            }
            for (uint256 i; i < 4; ++i) {
                assertGe(b[r] + s * SG_BLS_N[i], g[r][i], "the per-item line at or above every point");
            }
            assertLt(b[r] + s * 64 - g[r][3], 1_000, "the line within 1,000 of the n = 64 point");
        }
    }

    /// The `0x0121` verify row (`"item": "members"`): the forwarder's check of a hot-path signature (`verify`, as a minimal
    /// set is accepted there too) less the native key's, at n = 2, 16, 32, 64, each at the worst k of the two sides of the
    /// pinned `apk(S)` boundary (k = ⌊(n + 1)/2⌋ adds, k + 1 subtracts with the negation; unit weights, t = k); pinned
    /// `verify_0x0121_n<n>_k<k>` (metered) and `verify_0x0121_n<n>` (the worst, less the native key's); the line by
    /// `_blsFit` into `verify_0x0121_delta` (its gas at a count of 0) and `verify_0x0121_per_item` (its slope).
    function test_sdkGas_verifyBlsMulti() public {
        uint256 nat = _native();
        uint256[4][] memory g = new uint256[4][](1);
        bytes32 dg = keccak256("sdk-gas-verify-bls-multi");
        IUARegistry.UASig memory u;
        bytes32 ua;
        for (uint256 i; i < 4; ++i) {
            uint256 n = SG_BLS_N[i];
            for (uint256 k = (n + 1) / 2; k <= (n + 1) / 2 + 1 && k <= n; ++k) {
                BlsMultiKit.Group memory grp = _blsGroup(n, uint16(k), 100 * n + k);
                (bool ok,) = address(reg).call(_blsRegisterCd(grp));
                assertTrue(ok, "registerBlsMulti");
                u.signature = BlsMultiKit.sign(
                    grp, (uint256(1) << k) - 1, UAKinds.uaMessage(UAKinds.BLS12381_MULTI, UAKinds.PURPOSE_METATX, dg)
                );
                string memory key = string.concat("verify_0x0121_n", vm.toString(n), "_k", vm.toString(k));
                uint256 m = _metered(key, _cd(grp.ua, dg, u));
                if (m - nat > g[0][i]) g[0][i] = m - nat;
                ua = grp.ua;
            }
            _pin(string.concat("verify_0x0121_n", vm.toString(n)), g[0][i]);
        }
        (uint256 s, uint256[] memory b) = _blsFit(g);
        _pin("verify_0x0121_per_item", s);
        _pin("verify_0x0121_delta", b[0]);
        _sigBytes("verify_0x0121", ua, dg, u);
    }

    /// The `registerBlsMulti` base row (kind `account`, variant `registry`, `"item": "members"`): the registration of a group
    /// of n members (unit weights, t = n / 2; its PoP and calldata as `scaas-ua` builds them) by the relayer, execution gas
    /// with its state gas (`SdkGasRows._measure`), at n = 2, 16, 32, 64 (keys `account_registerBlsMulti_n<n>_<lane>_registry`):
    /// `fresh` the registry's first `0x0121` registration (the kind's list count slot new: what the SDK quotes, it reads no
    /// list), `used` one after another group's. The line by `_blsFit` over both into `account_registerBlsMulti_<fresh|used>_registry`
    /// (the gas at a count of 0) and `account_registerBlsMulti_per_item_registry`.
    function test_sdkGas_registerBlsMulti() public {
        uint256[4][] memory g = new uint256[4][](2);
        bytes memory other = _blsRegisterCd(_blsGroup(2, 1, 7));
        for (uint256 i; i < 4; ++i) {
            uint256 n = SG_BLS_N[i];
            sgCountTag = string.concat("n", vm.toString(n), "_");
            bytes memory cd = _blsRegisterCd(_blsGroup(n, uint16(n / 2), 1_000 + n));
            uint256 snap = vm.snapshotState();
            g[0][i] = _measure(_k("account", "registerBlsMulti", "fresh", "registry"), address(reg), cd);
            vm.revertToState(snap);
            (bool ok,) = address(reg).call(other);
            assertTrue(ok, "another group first");
            g[1][i] = _measure(_k("account", "registerBlsMulti", "used", "registry"), address(reg), cd);
            vm.revertToState(snap);
        }
        sgCountTag = "";
        (uint256 s, uint256[] memory b) = _blsFit(g);
        _pin("account_registerBlsMulti_per_item_registry", s);
        _pin("account_registerBlsMulti_fresh_registry", b[0]);
        _pin("account_registerBlsMulti_used_registry", b[1]);
    }

    // --- msig (0x0120): a row counted by the slots that sign ---

    /// A slot of a measured structure: an EOA (`pk`), an inner `msig` (`sgInner`) or a derived key, whose signature is `len`
    /// bytes (`_acceptAny`).
    struct Slot {
        uint16 kind;
        bytes32 id;
        uint256 pk;
        uint256 len;
    }

    uint256 internal constant SG_OWNER_PK = 0x5100;
    bytes32 internal constant SG_MSIG_DG = keccak256("sdk-gas-verify-msig");
    uint256[4] internal SG_MSIG_K = [uint256(2), 4, 8, 16];
    mapping(bytes32 msig => Slot[]) internal sgInner; // an inner `msig`'s slots, all signing

    function _eoa(uint256 pk) internal pure returns (Slot memory) {
        return Slot(UAKinds.EVM_EOA, _pad(vm.addr(pk)), pk, 65);
    }

    /// The structure of `s` at threshold `t`, unit weights, disabled slots after them up to `slots`.
    function _structure(Slot[] memory s, uint256 t, uint256 slots)
        internal
        pure
        returns (IUARegistry.MsigStructure memory st)
    {
        st.threshold = uint16(t);
        st.members = new IUARegistry.MsigMember[](slots);
        for (uint256 i; i < slots; ++i) {
            Slot memory x = i < s.length ? s[i] : _eoa(0xD000 + i);
            st.members[i] = IUARegistry.MsigMember(x.kind, x.id, 1);
        }
    }

    /// `updateMsig` of `ua` to version `v`, signed by its slot 0 alone.
    function _update(bytes32 ua, uint64 v, IUARegistry.MsigStructure memory st, uint256 enabled) internal {
        uint64 until = uint64(block.number + 100);
        IUARegistry.MemberSig[] memory a = new IUARegistry.MemberSig[](1);
        a[0].sig = _ecdsa(SG_OWNER_PK, UAKinds.msigUpdateDigest(ua, chainUidA, address(reg), v, st, enabled, until));
        reg.updateMsig(ua, v, st, enabled, until, a, chainUidA);
    }

    function _accept(bytes32 ua, Slot[] memory s, uint256 i) internal {
        IUARegistry.MemberSig memory m = _slotSig(s[i], UAKinds.membershipDigest(ua, s[i].id), true);
        m.index = uint16(i);
        reg.acceptMembership(ua, m);
    }

    /// Slot `x`'s signature over the member digest `h` (an EOA's over its `UAAuth`, an inner `msig`'s slots' over the inner
    /// member digest's), or over the typed digest `h` itself (`typed`: an acceptance).
    function _slotSig(Slot memory x, bytes32 h, bool typed) internal view returns (IUARegistry.MemberSig memory m) {
        if (x.kind == UAKinds.EVM_EOA) {
            m.sig = _ecdsa(x.pk, typed ? h : reg.uaAuthDigest(x.id, UAKinds.PURPOSE_MEMBER, h));
        } else if (x.kind == UAKinds.MSIG) {
            Slot[] memory in_ = sgInner[x.id];
            m.members = new IUARegistry.InnerSig[](in_.length);
            if (!typed) h = _memberDigest(x.id, UAKinds.PURPOSE_MEMBER, h);
            for (uint256 j; j < in_.length; ++j) {
                m.members[j] = IUARegistry.InnerSig(uint16(j), _slotSig(in_[j], h, typed).sig);
            }
        } else {
            m.sig = new bytes(x.len);
        }
    }

    /// The first structure of `n` EOAs from secret `pk` at threshold `t`: its key data and the secrets by slot.
    function _eoaKey(uint256 n, uint256 t, uint256 pk) internal pure returns (bytes memory d, uint256[] memory sk) {
        Member[] memory m = new Member[](n);
        for (uint256 i; i < n; ++i) {
            m[i] = Member(UAKinds.EVM_EOA, _pad(vm.addr(pk + i)), 1);
        }
        d = _msigKey(uint16(t), m); // sorts `m` by id
        sk = new uint256[](n);
        for (uint256 i; i < n; ++i) {
            for (uint256 j; j < n; ++j) {
                if (_pad(vm.addr(pk + j)) == m[i].id) sk[i] = pk + j;
            }
        }
    }

    /// `_eoaKey` registered, every slot accepted: an `msig` never updated.
    function _firstMsig(uint256 n, uint256 t, uint256 pk) internal returns (bytes32 ua, Slot[] memory s) {
        (bytes memory d, uint256[] memory sk) = _eoaKey(n, t, pk);
        ua = UACall.register(reg, UAKinds.MSIG, d, _none(), "", "");
        s = new Slot[](n);
        for (uint256 i; i < n; ++i) {
            s[i] = _eoa(sk[i]);
            _accept(ua, s, i);
        }
    }

    /// An `msig` of the slots `s` in this order (`s[0]` the EOA of `SG_OWNER_PK`), all accepted, at threshold `t`, at version 2:
    /// registered with its first slot alone and grown by `updateMsig`, so any order is reached (a first structure is sorted).
    /// While it grows the registry reads a `txGasCap` of 2^40: at a chain's own cap it refuses what one transaction could not
    /// update or debit (`UAMsigSlots`, `UAPqzHolder`), which the gas of a check does not depend on.
    function _grownMsig(Slot[] memory s, uint256 t, uint256 slots) internal returns (bytes32 ua) {
        (bytes memory d,) = _eoaKey(1, 1, SG_OWNER_PK);
        vm.mockCall(address(reg), abi.encodeCall(IUARegistry.txGasCap, ()), abi.encode(uint64(1) << 40));
        ua = UACall.register(reg, UAKinds.MSIG, d, _none(), "", "");
        _accept(ua, s, 0);
        uint256 enabled = (uint256(1) << s.length) - 1;
        _update(ua, 1, _structure(s, 1, slots), enabled);
        for (uint256 i = 1; i < s.length; ++i) {
            _accept(ua, s, i);
        }
        _update(ua, 2, _structure(s, t, slots), enabled);
        vm.clearMockedCalls();
    }

    /// The `UASig` of `ua` by its slots `from .. from + k`, with the version tag of version `v` (0: none).
    function _msigSig(bytes32 ua, Slot[] memory s, uint256 from, uint256 k, uint64 v)
        internal
        view
        returns (IUARegistry.UASig memory u)
    {
        bytes32 md = _memberDigest(ua, UAKinds.PURPOSE_METATX, SG_MSIG_DG);
        if (v != 0) u.signature = abi.encodePacked(v);
        u.members = new IUARegistry.MemberSig[](k);
        for (uint256 i; i < k; ++i) {
            u.members[i] = _slotSig(s[from + i], md, false);
            u.members[i].index = uint16(from + i);
        }
    }

    /// `_metered` without a pin.
    function _check(bytes32 ua, IUARegistry.UASig memory u) internal returns (uint256 g) {
        vm.prank(SG_RELAYER);
        g = meter.run(address(fwd), _cd(ua, SG_MSIG_DG, u));
        assertEq(vm.lastFrameGas().gasStateUsed, 0, "a check writes nothing");
    }

    /// The `0x0120` verify row (`"item": "members"`, the slots that SIGN): the forwarder's check of an `msig` of 16 EOA slots,
    /// never updated, at threshold k = 2, 4, 8, 16, less the native key's; a member's slope holds one native check. Pinned
    /// `verify_0x0120_k<k>` (metered) and the line by the steepest slope, `verify_0x0120_per_item` and `verify_0x0120_delta`.
    /// The 16-slot first structure is the dearest: held here at or above the last k slots signing, a structure of k slots, and
    /// one grown by `updateMsig` with 16 and with 256 slots, the most there are (240 disabled: a listed slot costs its bytes'
    /// read alone). Pinned beside it `verify_0x0120_sig_bytes` (the
    /// version tag of an updated structure) and `verify_0x0120_member_bytes`, what a member adds to the calldata beside its
    /// own signature's padded bytes; and `verify_0x0120_memory_divisor`, the sum's memory term (`_holdSum`).
    function test_sdkGas_verifyMsig() public {
        uint256 nat = _native();
        uint256[4] memory g;
        for (uint256 i; i < 4; ++i) {
            uint256 k = SG_MSIG_K[i];
            uint256 snap = vm.snapshotState();
            (bytes32 ua, Slot[] memory s) = _firstMsig(16, k, SG_OWNER_PK);
            uint256 m = _metered(
                string.concat("verify_0x0120_k", vm.toString(k)), _cd(ua, SG_MSIG_DG, _msigSig(ua, s, 0, k, 0))
            );
            g[i] = m - nat;
            assertLe(_check(ua, _msigSig(ua, s, 16 - k, k, 0)), m, "the last slots");
            vm.revertToState(snap);
            (ua, s) = _firstMsig(k, k, SG_OWNER_PK);
            assertLe(_check(ua, _msigSig(ua, s, 0, k, 0)), m, "a structure of k slots");
            vm.revertToState(snap);
            s = new Slot[](16);
            for (uint256 j; j < 16; ++j) {
                s[j] = _eoa(SG_OWNER_PK + j);
            }
            for (uint256 slots = 16; slots <= 256; slots *= 16) {
                ua = _grownMsig(s, k, slots);
                assertEq(reg.msigOf(ua).members.length, slots, "slots");
                assertLe(_check(ua, _msigSig(ua, s, 16 - k, k, 2)), m, "an updated structure");
                vm.revertToState(snap);
            }
        }
        uint256 slope;
        uint256 base;
        for (uint256 i = 1; i < 4; ++i) {
            uint256 d = SG_MSIG_K[i] - SG_MSIG_K[i - 1];
            uint256 c = (g[i] - g[i - 1] + d - 1) / d;
            if (c > slope) slope = c;
        }
        for (uint256 i; i < 4; ++i) {
            if (g[i] - slope * SG_MSIG_K[i] > base) base = g[i] - slope * SG_MSIG_K[i];
        }
        _pin("verify_0x0120_per_item", slope);
        _pin("verify_0x0120_delta", base);
        _msigBytes();
    }

    function _msigBytes() internal {
        IUARegistry.UASig memory u;
        u.signature = abi.encodePacked(uint64(1));
        _sigBytes("verify_0x0120", 0, SG_MSIG_DG, u);
        u.members = new IUARegistry.MemberSig[](1);
        u.members[0].sig = new bytes(65);
        uint256 one = _cd(0, SG_MSIG_DG, u).length;
        u.members = new IUARegistry.MemberSig[](2);
        (u.members[0].sig, u.members[1].sig) = (new bytes(65), new bytes(65));
        _pin("verify_0x0120_member_bytes", _cd(0, SG_MSIG_DG, u).length - one - 96); // 65 bytes in three words
        _pin("verify_0x0120_memory_divisor", SG_MSIG_MEMORY);
    }

    // What the SDK quotes for an `msig`, over the native check: the row at the slots that sign, each slot's own row (its kind's
    // excess over the native check; an inner `msig`: this row again at its own signers, with their rows), and `bytes^2 / 32,768`
    // for the memory, `bytes` the members' calldata. The EVM's memory costs words^2 / 512, bytes^2 / 524,288, beside its linear part:
    // the term is that of about four copies of the signatures at once, so many large signatures cost more than each alone; the registry's budget bounds how many (`..._mostBytes`). `_holdSum` holds that sum at or above a measured
    // check. The registry calls a slot's verifier as it calls a single key's, so every verifier is replaced here by one that
    // accepts anything at once, on both sides: compared is the registry's and the forwarder's own work, the memory included.

    uint256 internal constant SG_MSIG_MEMORY = 32_768;
    /// What each derived kind's own check costs over the native one (`_keySlot`).
    mapping(uint16 kind => uint256) internal sgDelta;
    uint256 internal sgNat;

    function _acceptAny() internal {
        sgNat = _native();
        bytes memory c = address(new SdkGasAcceptAny()).code;
        for (uint16 k = 0x0100; k <= 0x0141; ++k) {
            address v = k == UAKinds.MSIG ? address(0) : reg.verifierOf(k);
            if (v != address(0)) vm.etch(v, c);
        }
    }

    /// A signature's bytes by kind: WebAuthn's at ua-rs's assertion cap, the PQ kinds' their fixed or largest.
    function _sigLen(uint16 kind) internal pure returns (uint256) {
        if (kind == 0x0100) return 1_248;
        if (kind == 0x0121) return 136;
        if (kind == 0x0130) return 2_420;
        if (kind == 0x0131) return 3_309;
        if (kind == 0x0132) return 666;
        if (kind == 0x0133) return 7_856;
        if (kind == 0x0134) return 4_627;
        if (kind == 0x0135) return 1_280;
        return 192;
    }

    /// Key `i` of `kind`: a P-256 key, or the vectors' (`i` in a PQ key's last byte). External: the vector file's memory is freed.
    function keyOf(uint16 kind, uint256 i) external view returns (bytes memory k) {
        if (kind == 0x0100 || kind == 0x0101) {
            (uint256 x, uint256 y) = vm.publicKeyP256(uint256(kind) << 16 | (i + 1));
            return kind == 0x0100 ? abi.encodePacked(x, y, keccak256("rp")) : abi.encodePacked(x, y);
        }
        bool pq = kind >= 0x0130 && kind <= 0x0135;
        string memory j = pq ? vm.readFile("../vectors/ua/pq_signatures.json") : sj;
        for (uint256 q; k.length == 0; ++q) {
            string memory r = string.concat(pq ? ".kinds[" : ".derived[", vm.toString(q), "].");
            if (vm.parseJsonUint(j, string.concat(r, "kind")) != kind) continue;
            k = vm.parseJsonBytes(j, string.concat(r, "keyData"));
        }
        if (i != 0) k[k.length - 1] = bytes1(uint8(i));
    }

    /// Key `i` of `kind` registered: its slot; its own check measured (`sgDelta`).
    function _keySlot(uint16 kind, uint256 i) internal returns (Slot memory x) {
        x = Slot(kind, 0, 0, _sigLen(kind));
        IUARegistry.UASig memory u;
        u.signature = new bytes(x.len);
        if (kind == 0x0121) {
            BlsMultiKit.Group memory grp = _blsGroup(64, 32, 9);
            (bool ok,) = address(reg).call(_blsRegisterCd(grp));
            assertTrue(ok, "registerBlsMulti");
            x.id = grp.ua;
        } else {
            bytes memory k = this.keyOf(kind, i);
            x.id = UACall.register(reg, kind, k, _none(), u.signature, "");
            if (UAStore.vkLength(kind) == 0) u.keyData = k;
        }
        if (sgDelta[kind] == 0) sgDelta[kind] = _check(x.id, u) - sgNat;
    }

    function _keySlots(uint16 kind, uint256 n) internal returns (Slot[] memory s) {
        s = new Slot[](n);
        for (uint256 i; i < n; ++i) {
            s[i] = _keySlot(kind, i);
        }
    }

    /// `s` (one an EOA) registered as a first structure, sorted by id, all of them needed, and accepted; the PoP by every slot
    /// where a PQ member makes the structure PQ-eligible. `sgInner` holds it. External: the registry's refusal is caught.
    function firstOf(Slot[] memory s) external returns (bytes32 ua) {
        for (uint256 i = 1; i < s.length; ++i) {
            for (uint256 j = i; j > 0 && s[j - 1].id > s[j].id; --j) {
                (s[j - 1], s[j]) = (s[j], s[j - 1]);
            }
        }
        Member[] memory m = new Member[](s.length);
        bool pq;
        for (uint256 i; i < s.length; ++i) {
            m[i] = Member(s[i].kind, s[i].id, 1);
            pq = pq || _pqSlot(s[i]);
        }
        bytes memory d = _msigKey(uint16(s.length), m);
        ua = UAKinds.uaOf(UAKinds.MSIG, d);
        IUARegistry.MemberSig[] memory pop = new IUARegistry.MemberSig[](pq ? s.length : 0);
        bytes32 h = UAKinds.registrationDigest(ua, UAKinds.MSIG, 0, UAKinds.kemRecordHash(ua, 0, ""), 0);
        for (uint256 i; i < pop.length; ++i) {
            pop[i] = _slotSig(s[i], h, true);
            pop[i].index = uint16(i);
        }
        reg.registerMsig(UACall.structure(d), _none(), pop, "");
        for (uint256 i; i < s.length; ++i) {
            _accept(ua, s, i);
            sgInner[ua].push(s[i]);
        }
    }

    function _pqSlot(Slot memory x) internal view returns (bool) {
        if (x.kind != UAKinds.MSIG) return x.kind >= 0x0130 && x.kind <= 0x0135;
        for (uint256 i; i < sgInner[x.id].length; ++i) {
            if (_pqSlot(sgInner[x.id][i])) return true;
        }
        return false;
    }

    /// The row and the slots' own rows of `s`, all signing, and the bytes of their signatures in the calldata.
    function _sumOf(Slot[] memory s) internal view returns (uint256 gas, uint256 len) {
        (bool a, uint256 base) = this.sgRead("verify_0x0120_delta");
        (bool b, uint256 slope) = this.sgRead("verify_0x0120_per_item");
        (bool c, uint256 member) = this.sgRead("verify_0x0120_member_bytes");
        assertTrue(a && b && c, "the row is pinned (test_sdkGas_verifyMsig)");
        gas = base + slope * s.length;
        for (uint256 i; i < s.length; ++i) {
            len += member + (s[i].len + 31) / 32 * 32;
            if (s[i].kind != UAKinds.MSIG) {
                gas += sgDelta[s[i].kind];
                continue;
            }
            (uint256 g, uint256 l) = _sumOf(sgInner[s[i].id]);
            (gas, len) = (gas + g, len + l);
        }
    }

    /// The check of the `msig` `ua` of `s`, every slot signing, is at most the sum; logged with the memory term's part.
    function _holdSum(bytes32 ua, Slot[] memory s, uint64 v, string memory what) internal returns (uint256 g) {
        g = _check(ua, _msigSig(ua, s, 0, s.length, v)) - sgNat;
        (uint256 sum, uint256 len) = _sumOf(s);
        emit log_named_uint(string.concat(what, ": measured  "), g);
        emit log_named_uint(string.concat(what, ": sum       "), sum + len * len / SG_MSIG_MEMORY);
        emit log_named_uint(string.concat(what, ": its memory"), len * len / SG_MSIG_MEMORY);
        assertLe(g, sum + len * len / SG_MSIG_MEMORY, what);
    }

    /// `_holdSum` of `s` as a first structure; `false`: the registry's budget refuses it (`UAKeyData(0x0120)`).
    function _holdFirst(Slot[] memory s, string memory what) internal returns (bool ok) {
        uint256 snap = vm.snapshotState();
        try this.firstOf(s) returns (bytes32 ua) {
            _holdSum(ua, sgInner[ua], 0, what);
            ok = true;
        } catch (bytes memory e) {
            assertEq(e, abi.encodeWithSelector(IUARegistry.UAKeyData.selector, UAKinds.MSIG), what);
        }
        vm.revertToState(snap);
    }

    /// The owner's EOA, then `n` slots of `a` and `m` of `b`.
    function _with(Slot[] memory a, uint256 n, Slot[] memory b, uint256 m) internal pure returns (Slot[] memory s) {
        s = new Slot[](1 + n + m);
        s[0] = _eoa(SG_OWNER_PK);
        for (uint256 i; i < n; ++i) {
            s[1 + i] = a[i];
        }
        for (uint256 i; i < m; ++i) {
            s[1 + n + i] = b[i];
        }
    }

    /// One slot of each kind (FN-DSA's two by themselves: the budget).
    function test_sdkGas_verifyMsigSum_everyKind() public {
        _acceptAny();
        uint16[14] memory k = [
            uint16(0x0100),
            0x0101,
            0x0102,
            0x0103,
            0x0104,
            0x0105,
            0x0106,
            0x0107,
            0x0108,
            0x0121,
            0x0130,
            0x0131,
            0x0134,
            0x0133
        ];
        Slot[] memory a = new Slot[](14);
        for (uint256 i; i < 14; ++i) {
            a[i] = _keySlot(k[i], 0);
        }
        assertTrue(_holdFirst(_with(a, 14, a, 0), "one slot of each kind"), "registered");
        (a[0], a[1]) = (_keySlot(0x0132, 0), _keySlot(0x0135, 0));
        assertTrue(_holdFirst(_with(a, 2, a, 0), "FN-DSA-512 and FN-DSA-1024"), "registered");
    }

    /// As many slots of one kind as a structure takes or the registry's budget admits.
    function test_sdkGas_verifyMsigSum_oneKind() public {
        _acceptAny();
        uint16[8] memory k = [uint16(0x0100), 0x0101, 0x0130, 0x0131, 0x0134, 0x0133, 0x0132, 0x0135];
        for (uint256 i; i < 8; ++i) {
            uint256 snap = vm.snapshotState();
            Slot[] memory a = _keySlots(k[i], 15);
            uint256 n = 15;
            while (!_holdFirst(_with(a, n, a, 0), string.concat(vm.toString(n), " slots of ", _hex4(k[i])))) --n;
            assertGt(n, 1, "several");
            vm.revertToState(snap);
        }
    }

    /// The most signature bytes the budget admits: SLH-DSA-128s (7,856 bytes) beside ML-DSA-87 (4,627, the most bytes for its
    /// cap), and inner `msig`s of ML-DSA-87 slots. The first count refused is refused by the budget (`_holdFirst`), so nothing
    /// larger registers.
    function test_sdkGas_verifyMsigSum_mostBytes() public {
        _acceptAny();
        Slot[] memory ml = _keySlots(0x0134, 15);
        Slot[] memory sl = _keySlots(0x0133, 15);
        uint256 n = 15;
        while (!_holdFirst(_with(sl, n, ml, 15 - n), string.concat(vm.toString(n), " SLH-DSA, the rest ML-DSA-87"))) --n;
        assertTrue(n > 1 && n < 15, "the budget's bound");
        for (uint256 w = 15; w >= 7; w -= 4) {
            uint256 snap = vm.snapshotState();
            Slot[] memory in_ = new Slot[](15);
            for (uint256 q; q < 15; ++q) {
                in_[q] = _inner(ml, w, 0x9000 + q);
            }
            n = 15;
            while (!_holdFirst(_with(in_, n, sl, 0), _name(n, w, 0))) --n;
            assertTrue(n > 1 && n < 15, "the budget's bound");
            uint256 m = 15 - n;
            while (!_holdFirst(_with(in_, n, sl, m), _name(n, w, m))) --m; // the budget's rest in SLH-DSA
            vm.revertToState(snap);
        }
        _needsMemoryTerm(ml);
    }

    function _name(uint256 n, uint256 w, uint256 m) internal pure returns (string memory) {
        return string.concat(vm.toString(n), " inner of ", vm.toString(w), " ML-DSA-87, ", vm.toString(m), " SLH-DSA");
    }

    /// An inner `msig` of the EOA `pk` and `n` slots of `a`, registered.
    function _inner(Slot[] memory a, uint256 n, uint256 pk) internal returns (Slot memory) {
        Slot[] memory s = _with(a, n, a, 0);
        s[0] = _eoa(pk);
        return Slot(UAKinds.MSIG, this.firstOf(s), 0, 0);
    }

    /// The control: two inner `msig`s of 15 ML-DSA-87 slots cost more than the sum without the memory term.
    function _needsMemoryTerm(Slot[] memory ml) internal {
        Slot[] memory in_ = new Slot[](2);
        (in_[0], in_[1]) = (_inner(ml, 15, 0x9000), _inner(ml, 15, 0x9001));
        bytes32 ua = this.firstOf(_with(in_, 2, in_, 0));
        Slot[] memory s = sgInner[ua];
        (uint256 sum,) = _sumOf(s);
        assertGt(_check(ua, _msigSig(ua, s, 0, 3, 0)) - sgNat, sum, "the sum without its memory term falls short");
    }

    /// Inner `msig`s of EOAs, as many as the budget admits.
    function test_sdkGas_verifyMsigSum_inner() public {
        _acceptAny();
        Slot[] memory e = new Slot[](15);
        for (uint256 i; i < 15; ++i) {
            e[i] = _eoa(0xA000 + i);
        }
        for (uint256 w = 1; w <= 15; w += 7) {
            Slot[] memory in_ = new Slot[](15);
            for (uint256 q; q < 15; ++q) {
                in_[q] = _inner(e, w, 0x9000 + q);
            }
            uint256 n = 15;
            while (!_holdFirst(
                    _with(in_, n, in_, 0), string.concat(vm.toString(n), " inner of EOAs ", vm.toString(w + 1))
                )) --n;
            assertGt(n, 0, "one");
        }
    }

    /// The order of the slots: 15 in four groups (3 SLH-DSA-128s; 4 ML-DSA-87; 4 WebAuthn; an inner `msig` of two EOAs and 3
    /// EOAs), after the owner's, in each of the 24 orders of the groups (`_grownMsig`: a first structure is sorted). The
    /// dearest is held to the sum as all are, and the spread is logged: the memory's size does not depend on the order.
    function test_sdkGas_verifyMsigSum_everyOrder() public {
        _acceptAny();
        Slot[] memory g = new Slot[](15);
        for (uint256 i; i < 11; ++i) {
            g[i] = _keySlot(i < 3 ? 0x0133 : i < 7 ? 0x0134 : 0x0100, i);
        }
        for (uint256 i = 12; i < 15; ++i) {
            g[i] = _eoa(SG_OWNER_PK + i);
        }
        g[11] = _inner(_one(_eoa(0x9100)), 1, 0x9000);
        (uint256 lo, uint256 hi, uint256 orders) = (type(uint256).max, 0, 0);
        for (uint256 p; p < 256; ++p) {
            uint256[4] memory o = [p & 3, p >> 2 & 3, p >> 4 & 3, p >> 6];
            if ((1 << o[0] | 1 << o[1] | 1 << o[2] | 1 << o[3]) != 15) continue;
            uint256 snap = vm.snapshotState();
            Slot[] memory s = _ordered(g, o);
            uint256 m = _holdSum(_grownMsig(s, 16, 16), s, 2, string.concat("order ", vm.toString(p)));
            vm.revertToState(snap);
            (lo, hi, orders) = (m < lo ? m : lo, m > hi ? m : hi, orders + 1);
        }
        assertEq(orders, 24, "every order of four groups");
        emit log_named_uint("the dearest order over the cheapest", hi - lo);
    }

    function _one(Slot memory x) internal pure returns (Slot[] memory s) {
        s = new Slot[](1);
        s[0] = x;
    }

    /// The owner's EOA, then the groups `g[0..3)`, `[3..7)`, `[7..11)`, `[11..15)` in the order `o`.
    function _ordered(Slot[] memory g, uint256[4] memory o) internal pure returns (Slot[] memory s) {
        s = new Slot[](16);
        s[0] = _eoa(SG_OWNER_PK);
        uint256 at = 1;
        for (uint256 i; i < 4; ++i) {
            for (uint256 j = o[i] == 0 ? 0 : 4 * o[i] - 1; j < 4 * o[i] + 3; ++j) {
                s[at++] = g[j];
            }
        }
    }
}
