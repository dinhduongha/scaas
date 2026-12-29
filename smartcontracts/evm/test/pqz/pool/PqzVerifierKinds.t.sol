// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzOffchainBase} from "../helpers/PqzOffchainBase.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {OpenFactory} from "../../../src/factory/OpenFactory.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {UAKinds} from "../../../src/ua/UAKinds.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {UACall} from "../../ua/UACall.sol";
import {Catalogue, pqzEnv} from "../../helpers/Catalogue.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {nid} from "../../helpers/Ids.sol";
import {PQZ_UID, PQZL_ID} from "../helpers/PqzRegistryBase.sol";
import {UARegistry} from "../../../src/ua/UARegistry.sol";
import {UARegistryRegLib} from "../../../src/ua/UARegistryRegLib.sol";
import {PqUA} from "../../../src/ua/PqUA.sol";
import {MldsaVerifier} from "../../../src/ua/MlDsa.sol";
import {P256Verifier} from "../../../src/ua/verifiers/P256Verifier.sol";
import {PqzNamed} from "../helpers/PqzNamed.sol";

using PqzNamed for NormalPqzToken;
using PqzNamed for IPqzToken;

/// A stand-in verifier of a pure-Solidity PQ kind (the fixture's `SlhStandIn` form, controller call T24c-1 (2)): burns `B`,
/// accepts a signature whose first word is `keccak256(abi.encode(key, message))` (so another key's signature is refused) or
/// the registration marker `POP` (the registry computes the PoP message; the marker is used for registrations only).
contract KeyedStandIn {
    bytes32 internal constant POP = keccak256("stand-in pop");
    uint256 internal immutable B;

    constructor(uint256 b) {
        B = b;
    }

    function verify(bytes calldata key, bytes32 m, bytes calldata sig) external view returns (bool) {
        return _ok(key, m, sig);
    }

    function verifyPop(bytes calldata key, bytes32 m, bytes calldata sig) external view returns (bool) {
        return _ok(key, m, sig);
    }

    function _ok(bytes calldata key, bytes32 m, bytes calldata sig) internal view returns (bool) {
        uint256 g0 = gasleft();
        while (g0 - gasleft() < B) {}
        if (sig.length < 32) return false;
        bytes32 w = bytes32(sig[:32]);
        return w == POP || w == keccak256(abi.encode(key, m));
    }
}

/// An `mldsa87` stand-in without a precompile (`PRECOMPILE()` 0): the registry verifies on the complete three-part cache only
/// (`verifyCached`, keyed on the parts' stored bytes, as `KeyedStandIn` on the key: a part cached again verifies the same);
/// the FIPS-key path refuses (the real one is 32,553,838 gas, over 2^24).
contract CachedStandIn {
    bytes32 internal constant POP = keccak256("stand-in pop");
    uint256 internal immutable B;

    constructor(uint256 b) {
        B = b;
    }

    function PRECOMPILE() external pure returns (address) {
        return address(0);
    }

    function expandedKeyPart(bytes calldata pk, uint256 part) external pure returns (bytes memory) {
        return abi.encode(keccak256(pk), part);
    }

    function verifyCached(bytes calldata ek, bytes32 m, bytes calldata sig) external view returns (bool) {
        uint256 g0 = gasleft();
        while (g0 - gasleft() < B) {}
        if (sig.length < 32 || ek.length != 60) return false;
        bytes32 w = bytes32(sig[:32]);
        bytes memory parts;
        for (uint256 i; i < 3; ++i) {
            parts = bytes.concat(parts, address(bytes20(ek[20 * i:20 * i + 20])).code);
        }
        return w == POP || w == keccak256(abi.encode(parts, m));
    }

    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bool) {
        return false;
    }

    function verifyPop(bytes calldata, bytes32, bytes calldata) external pure returns (bool) {
        return false;
    }
}

/// @notice pqz-pool L2 Task 24c (CTR-PQZ-0028's Change of 2026-12-16, its rulings R1-R5 and controller calls T24c-1;
///         pq-zero-knowledge.md#verifier-bound): the `OFFCHAIN` verifier kinds widened (`fndsa512`, `fndsa1024`,
///         `slhdsa128s`, `mldsa87`) and the verifier's gas bound on the strict path (init, a proposal, a confirm):
///         `W + ⌊W / 63⌋ + 5,000 + REST + 16 · A ≤ cap` and `REST_FLOOR + 64 · A ≤ cap` (controller call T24c-2), `cap` the
///         registry's `txGasCap()`, `REST` / `REST_FLOOR` the set's `PqzSet.PQZ_VERIFIER_REST_GAS` /
///         `PQZ_VERIFIER_REST_FLOOR_GAS`. The registry's kind, cap and structure views are answered per
///         test (the registry's own kind and signature rules are its own tests', T24c-1 (2)); a verdict lands through
///         the fixture's registry. UNAUDITED.
contract PqzVerifierKindsTest is PqzOffchainBase {
    uint64 internal constant NOTICE = 3 days;
    uint256 internal constant NATIVE_W = 400_000; // UAStore.SMART_KEY_1271_GAS, the registry's worst native cap (T24c-1 (4))
    OpenFactory internal fN; // a factory whose notice period is 3 days
    bytes32 internal me;
    bytes32 internal constant POP = keccak256("stand-in pop");

    /// The fixture's registry with keyed stand-ins for the four added kinds (the fixture's burns and caps for `slhdsa128s`
    /// and `fndsa512`; `fndsa1024` and `mldsa87` at 1,000,000, a cap every set's bound admits: the Change's table caps are
    /// the bound tests' and `test_verifierBound_thisSet`'s, through `verifyCap`).
    function _registryStack() internal override {
        (bytes memory valid, bytes memory invalid) = _mockMlDsa();
        mlv = new MldsaVerifier(UAKinds.MLDSA65, ML65, valid, invalid, PqUA.probeGas(UAKinds.MLDSA65, 200_000));
        pqv = _newPqzVerifier(PQZL_ID);
        UARegistry.KindConfig[] memory k = new UARegistry.KindConfig[](7);
        k[0] = UARegistry.KindConfig(UAKinds.MLDSA65, address(mlv), 200_000, false, 0);
        k[1] = UARegistry.KindConfig(UAKinds.PQZ_MLWE, address(pqv), CAP_PQZ, false, 0);
        k[2] = UARegistry.KindConfig(UAKinds.SLHDSA128S, address(new KeyedStandIn(790_000)), 1_400_000, false, 0);
        k[3] = UARegistry.KindConfig(UAKinds.FNDSA512, address(new KeyedStandIn(2_300_000)), 2_500_000, false, 0);
        k[4] = UARegistry.KindConfig(UAKinds.FNDSA1024, address(new KeyedStandIn(600_000)), 1_000_000, false, 0);
        k[5] = UARegistry.KindConfig(UAKinds.MLDSA87, address(new CachedStandIn(600_000)), 1_000_000, false, 0);
        k[6] = UARegistry.KindConfig(UAKinds.P256, address(new P256Verifier()), 400_000, false, 0); // DeployBase's
        reg = new UARegistry(PQZ_UID, address(0), false, 12_000_000, 1 << 24, address(0), true, k);
    }

    function setUp() public {
        _offStack();
        me = nid(address(this));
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

    // ------------------------------------------------------------------ helpers

    function _cfgOf(bytes32 v) internal returns (IFactoryToken.TokenConfig memory c) {
        (vMode, vUA, vFixed) = (PqzCore.OFFCHAIN, v, false);
        c = _cfg(uint256(1) << 40);
        (vMode, vUA, vFixed) = (0, bytes32(0), false);
        c.admin = me;
    }

    function _tok(OpenFactory f, bytes32 v) internal returns (NormalPqzToken t) {
        t = NormalPqzToken(
            f.createToken(
                IOpenFactory.TokenKind.NORMAL_PQZ, 1, abi.encode(_cfgOf(v)), keccak256(abi.encode(v, gasleft()))
            )
        );
        _holders(address(t));
    }

    function createExt(bytes32 v) external returns (address) {
        return factory.createToken(
            IOpenFactory.TokenKind.NORMAL_PQZ, 1, abi.encode(_cfgOf(v)), keccak256(abi.encode(v, gasleft()))
        );
    }

    function _gasErr() internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IPqzToken.PqzVerifierGas.selector);
    }

    function _kindErr(uint16 k) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IPqzToken.PqzVerifierKind.selector, k);
    }

    /// A derived id the registry reports as `kind` (its kind rules are the registry's tests').
    function _asKind(bytes32 id, uint16 kind) internal {
        vm.mockCall(address(reg), abi.encodeCall(IUARegistry.kindOf, (id)), abi.encode(kind));
    }

    /// The registry's `verifyCap(kind)` answering `cap`.
    function _capOf(uint16 kind, uint256 cap) internal {
        vm.mockCall(address(reg), abi.encodeCall(IUARegistry.verifyCap, (kind)), abi.encode(uint64(cap)));
    }

    /// The slots of the `msig` `id` that can sign at the registry `r`: `msigStateOf`, every slot enabled (mocked).
    function _signs(address r, bytes32 id, uint256 bits) internal {
        vm.mockCall(r, abi.encodeCall(IUARegistry.msigStateOf, (id)), abi.encode(uint64(0), type(uint256).max, bits));
    }

    /// An `msig` of `kinds` / `ids`, each weight 1, threshold `k`, the given slots accepted.
    function _asMsig(bytes32 id, uint16 k, uint16[] memory kinds, bytes32[] memory ids, bool[] memory accepted)
        internal
    {
        _asKind(id, UAKinds.MSIG);
        IUARegistry.MsigStructure memory m;
        m.threshold = k;
        m.members = new IUARegistry.MsigMember[](kinds.length);
        uint256 bits;
        for (uint256 i; i < kinds.length; ++i) {
            m.members[i] = IUARegistry.MsigMember(kinds[i], ids[i], 1);
            if (accepted[i]) bits |= 1 << i;
        }
        vm.mockCall(address(reg), abi.encodeCall(IUARegistry.msigOf, (id)), abi.encode(m));
        _signs(address(reg), id, bits);
    }

    function _k3(uint16 a, uint16 b, uint16 c) internal pure returns (uint16[] memory k) {
        k = new uint16[](3);
        (k[0], k[1], k[2]) = (a, b, c);
    }

    function _i3(bytes32 a, bytes32 b, bytes32 c) internal pure returns (bytes32[] memory k) {
        k = new bytes32[](3);
        (k[0], k[1], k[2]) = (a, b, c);
    }

    function _a3(bool a, bool b, bool c) internal pure returns (bool[] memory k) {
        k = new bool[](3);
        (k[0], k[1], k[2]) = (a, b, c);
    }

    /// A signature's calldata as CTR-UA-0016 counts it: 192 + the kind's largest signature in words (the registry's
    /// `_sigBytes`; 1,024 for a classical kind and a native id).
    function _a(uint16 kind) internal pure returns (uint256) {
        uint256 s = 1_024;
        if (kind == UAKinds.MLDSA44) s = 2_420;
        else if (kind == UAKinds.MLDSA65) s = 3_309;
        else if (kind == UAKinds.FNDSA512) s = 666;
        else if (kind == UAKinds.SLHDSA128S) s = 7_856;
        else if (kind == UAKinds.MLDSA87) s = 4_627;
        else if (kind == UAKinds.FNDSA1024) s = 1_280;
        return 192 + (s + 31) / 32 * 32;
    }

    function _cap() internal view returns (uint256) {
        return IUARegistry(address(reg)).txGasCap();
    }

    /// The Change's inequalities, written apart from the token's code.
    function _fits(uint256 w, uint256 a, uint256 cap) internal pure returns (bool) {
        return w + w / 63 + 5_000 + PqzSet.PQZ_VERIFIER_REST_GAS + (16 + PqzCore.SIG_EXEC_GAS) * a <= cap
            && PqzSet.PQZ_VERIFIER_REST_FLOOR_GAS + 64 * a <= cap;
    }

    /// A `W` with `W + ⌊W / 63⌋ == t` (fails when none: the test's figures moved).
    function _wFor(uint256 t) internal pure returns (uint256 w) {
        for (w = t * 63 / 64 - 2; w <= t * 63 / 64 + 2; ++w) {
            if (w + w / 63 == t) return w;
        }
        revert("no exact W");
    }

    /// `v` taken strictly at init (a fresh token on `factory`): its outcome, `err` the revert data.
    function _init(bytes32 v) internal returns (bool ok, bytes memory err) {
        try this.createExt(v) {
            ok = true;
        } catch (bytes memory e) {
            err = e;
        }
    }

    function proposeExt(NormalPqzToken t, bytes32 v) external {
        t.pqzSetVerifier(v, EnvKit.codeUidOf(address(t)));
    }

    /// `v` proposed on a fresh notice token (verifier `vA`): its outcome.
    function _propose(bytes32 v) internal returns (bool ok, bytes memory err, NormalPqzToken t) {
        t = _tok(fN, vA);
        try this.proposeExt(t, v) {
            ok = true;
        } catch (bytes memory e) {
            err = e;
        }
    }

    /// `v` proposed, then confirmed at its eta: the confirm's outcome.
    function _confirm(bytes32 v) internal returns (bool ok, bytes memory err) {
        (bool p,, NormalPqzToken t) = _propose(v);
        assertTrue(p, "the proposal");
        vm.warp(block.timestamp + NOTICE);
        try this.proposeExt(t, v) {
            ok = true;
        } catch (bytes memory e) {
            err = e;
        }
    }

    /// `v` accepted at init, at a proposal and at its confirm.
    function _strictAccepted(bytes32 v, string memory what) internal {
        uint256 snap = vm.snapshotState();
        (bool ok, bytes memory err) = _init(v);
        assertTrue(ok, string.concat(what, ": init ", vm.toString(err)));
        (ok, err) = _confirm(v);
        assertTrue(ok, string.concat(what, ": proposal and confirm ", vm.toString(err)));
        vm.revertToState(snap);
    }

    /// `v` refused `err` at init, at a proposal, and at a confirm whose proposal passed under `before` (when set).
    function _strictRefused(bytes32 v, bytes memory want, string memory what) internal {
        uint256 snap = vm.snapshotState();
        (bool ok, bytes memory err) = _init(v);
        assertFalse(ok, string.concat(what, ": init accepted"));
        assertEq(err, want, string.concat(what, ": init's error"));
        NormalPqzToken t;
        (ok, err, t) = _propose(v);
        assertFalse(ok, string.concat(what, ": proposal accepted"));
        assertEq(err, want, string.concat(what, ": proposal's error"));
        vm.revertToState(snap);
    }

    // ------------------------------------------------------------------ kinds

    /// At `n2560-kmax16384` line 2 of the bound refuses a signature of `slhdsa128s` (`_wantAccepted`); where the kind, not the
    /// bound, is under test, the registry's cap is answered with room for it.
    function _capWithRoom() internal {
        if (_n2560()) {
            uint64 cap = uint64((1 << 24) + 64 * 9_280);
            vm.mockCall(address(reg), abi.encodeCall(IUARegistry.txGasCap, ()), abi.encode(cap));
        }
    }

    function _kindAccepted(uint16 kind) internal {
        if (kind == UAKinds.SLHDSA128S) _capWithRoom();
        bytes32 id = keccak256(abi.encode("new kind", kind));
        _asKind(id, kind);
        _capOf(kind, 250_000); // the precompile path's order: the kind, not the bound, is under test here
        _strictAccepted(id, "single key");
        bytes32 ms = keccak256(abi.encode("msig with", kind));
        _capOf(UAKinds.SECP256K1, 10_000);
        _asMsig(
            ms, 2, _k3(UAKinds.SECP256K1, kind, UAKinds.EVM_EOA), _i3(keccak256("s"), id, vB), _a3(true, true, true)
        );
        _strictAccepted(ms, "msig member");
    }

    function test_verifierKind_fndsa512_strictAccepted() public {
        _kindAccepted(UAKinds.FNDSA512);
    }

    function test_verifierKind_fndsa1024_strictAccepted() public {
        _kindAccepted(UAKinds.FNDSA1024);
    }

    function test_verifierKind_slhdsa128s_strictAccepted() public {
        _kindAccepted(UAKinds.SLHDSA128S);
    }

    /// R4: no strict-time cache check; the registry refuses an uncached key's verdict (`UAKeyNotCached`), its own tests'.
    function test_verifierKind_mldsa87_strictAccepted() public {
        _kindAccepted(UAKinds.MLDSA87);
    }

    /// The kinds outside the list keep `PqzVerifierKind`, single and as an `msig` member; a nested `msig` too.
    function test_verifierKind_othersStillRefused() public {
        uint16[3] memory k = [UAKinds.ZETHER_BLS12381, UAKinds.BLS12381_MINSIG, UAKinds.SCHNORR_BN254];
        for (uint256 i; i < 3; ++i) {
            bytes32 id = keccak256(abi.encode("refused", i));
            _asKind(id, k[i]);
            _capOf(k[i], 10_000);
            _strictRefused(id, _kindErr(k[i]), "single");
            bytes32 ms = keccak256(abi.encode("msig refused", i));
            _asMsig(
                ms,
                2,
                _k3(UAKinds.MLDSA65, k[i], UAKinds.SECP256K1),
                _i3(keccak256("a"), id, keccak256("c")),
                _a3(true, true, true)
            );
            _strictRefused(ms, _kindErr(k[i]), "msig member");
        }
        bytes32 inner = keccak256("inner");
        _asMsig(
            inner, 1, _k3(UAKinds.SECP256K1, UAKinds.P256, UAKinds.EVM_EOA), _i3("x", "y", vB), _a3(true, true, true)
        );
        bytes32 nested = keccak256("nested");
        _asMsig(
            nested,
            1,
            _k3(UAKinds.MLDSA65, UAKinds.MSIG, UAKinds.SECP256K1),
            _i3("a", inner, "c"),
            _a3(true, true, true)
        );
        _strictRefused(nested, _kindErr(UAKinds.MSIG), "nested msig");
    }

    // ------------------------------------------------------------------ verdicts landing (stand-ins, T24c-1 (2))

    /// The filler key of `kind` for `seed` (`fndsa*`: header, `seed`, zero coefficients, each `< q`).
    function _pk(uint16 kind, uint8 seed) internal pure returns (bytes memory k) {
        if (kind == UAKinds.FNDSA512) {
            k = new bytes(897);
            k[0] = 0x09;
        } else if (kind == UAKinds.FNDSA1024) {
            k = new bytes(1793);
            k[0] = 0x0a;
        } else {
            k = new bytes(kind == UAKinds.SLHDSA128S ? 32 : 2592); // slhdsa128s, mldsa87
        }
        k[1] = bytes1(seed);
    }

    /// The largest signature of `kind` (the registry's `_sigBytes`).
    function _sigLen(uint16 kind) internal pure returns (uint256) {
        return
            kind == UAKinds.FNDSA512
                ? 666
                : kind == UAKinds.FNDSA1024 ? 1_280 : kind == UAKinds.SLHDSA128S ? 7_856 : 4_627;
    }

    /// A stand-in signature: the word `w`, padded to the kind's largest signature.
    function _sig(uint16 kind, bytes32 w) internal pure returns (bytes memory) {
        return abi.encodePacked(w, new bytes(_sigLen(kind) - 32));
    }

    /// A UA of `kind` with the filler key of `seed` on the fixture's registry (`mldsa87`: its three cache parts first).
    function _pqUA(uint16 kind, uint8 seed) internal returns (bytes32) {
        bytes memory k = _pk(kind, seed);
        if (kind == UAKinds.MLDSA87) {
            for (uint256 p; p < 3; ++p) {
                reg.cacheExpandedKey(kind, k, p);
            }
        }
        return UACall.register(reg, kind, k, UACall.attrs("", 0, ""), _sig(kind, POP), "");
    }

    /// The key the stand-in checks a signature of `ua` on: the key, or `mldsa87`'s cache parts' stored bytes (in order).
    function _checked(uint16 kind, uint8 seed, bytes32 ua) internal view returns (bytes memory) {
        if (kind != UAKinds.MLDSA87) return _pk(kind, seed);
        address[3] memory p = IUARegistry(address(reg)).expandedKeyOf(ua);
        return bytes.concat(p[0].code, p[1].code, p[2].code);
    }

    /// `ua`'s (`kind`, key `seed`) verdict signature over the token digest `d`, purpose `pqz-verdict`.
    function _signed(uint16 kind, uint8 seed, bytes32 ua, bytes32 purpose, bytes32 d)
        internal
        view
        returns (bytes memory)
    {
        return _sig(kind, keccak256(abi.encode(_checked(kind, seed, ua), UAKinds.uaMessage(kind, purpose, d))));
    }

    /// An `OFFCHAIN` token whose verifier is `v`, `alice` shielded 10, and an op 1 of hers with its unsigned verdict.
    function _landing(bytes32 v)
        internal
        returns (NormalPqzToken t, IPqzToken.PqzTransferArgs memory a, IPqzToken.PqzSignedVerdict memory sv)
    {
        t = _tok(factory, v);
        _shieldOn(t, alice, 10);
        bytes memory st;
        (a, st) = _op1Of(t, alice, bob, 5, true);
        sv.pqzVerdict = _verdict(t, st, VPROOF);
    }

    /// A debit lands with a verdict `kind` signed (through its stand-in); one change each: the verdict over another statement
    /// (`PqzVerdictMismatch(3)`), signed by another key of the kind (`PqzVerdictRejected`).
    function _verdictLands(uint16 kind) internal {
        if (kind == UAKinds.SLHDSA128S) _capWithRoom();
        bytes32 v = _pqUA(kind, 70);
        _pqUA(kind, 71); // another key of the kind, registered
        (NormalPqzToken t, IPqzToken.PqzTransferArgs memory a, IPqzToken.PqzSignedVerdict memory sv) = _landing(v);
        bytes32 d = _verdictDigest(address(t), sv.pqzVerdict);
        sv.sig.signature = _signed(kind, 70, v, UAKinds.PURPOSE_PQZ_VERDICT, d);
        uint256 snap = vm.snapshotState();
        IPqzToken.PqzSignedVerdict memory other; // a fresh copy each (memory structs alias)
        (other.pqzVerdict, other.sig.signature) = (_copy(sv.pqzVerdict), sv.sig.signature);
        other.pqzVerdict.statementHash = keccak256("another statement");
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.PqzVerdictMismatch.selector, uint8(3)));
        t.mtxConfidentialTransferSingle(a, VPROOF, _pqAuth(), "", other);
        IPqzToken.PqzSignedVerdict memory byOther;
        byOther.pqzVerdict = _copy(sv.pqzVerdict);
        byOther.sig.signature = _signed(kind, 71, _uaOf(kind, 71), UAKinds.PURPOSE_PQZ_VERDICT, d);
        vm.expectRevert(IPqzToken.PqzVerdictRejected.selector);
        t.mtxConfidentialTransferSingle(a, VPROOF, _pqAuth(), "", byOther);
        vm.revertToState(snap);
        t.mtxConfidentialTransferSingle(a, VPROOF, _pqAuth(), "", sv);
    }

    function _copy(IPqzToken.PqzVerdict memory v) internal pure returns (IPqzToken.PqzVerdict memory) {
        return abi.decode(abi.encode(v), (IPqzToken.PqzVerdict));
    }

    function _uaOf(uint16 kind, uint8 seed) internal view returns (bytes32) {
        return IUARegistry(address(reg)).uaOf(kind, _pk(kind, seed));
    }

    function test_verifierKind_fndsa512_verdictLands() public {
        _verdictLands(UAKinds.FNDSA512);
    }

    function test_verifierKind_fndsa1024_verdictLands() public {
        _verdictLands(UAKinds.FNDSA1024);
    }

    function test_verifierKind_slhdsa128s_verdictLands() public {
        _verdictLands(UAKinds.SLHDSA128S);
    }

    function test_verifierKind_mldsa87_verdictLands() public {
        _verdictLands(UAKinds.MLDSA87);
    }

    /// R4: an `mldsa87` verifier without a precompile whose cache lost a part (a storage write: parts are never deleted) is
    /// refused at verification (`PqzVerdictRejected`: the registry's `UAKeyNotCached` is a refused check to the token); the
    /// part cached again, the same verdict lands.
    function test_verifierKind_mldsa87_uncached_refused_thenCachedLands() public {
        uint16 kind = UAKinds.MLDSA87;
        bytes32 v = _pqUA(kind, 70);
        (NormalPqzToken t, IPqzToken.PqzTransferArgs memory a, IPqzToken.PqzSignedVerdict memory sv) = _landing(v);
        sv.sig.signature = _signed(kind, 70, v, UAKinds.PURPOSE_PQZ_VERDICT, _verdictDigest(address(t), sv.pqzVerdict));
        address part2 = IUARegistry(address(reg)).expandedKeyOf(v)[2];
        bytes32 slot = bytes32(uint256(keccak256(abi.encode(v, uint256(3)))) + 2); // UAStore.ekPtr[v][2]
        assertEq(address(uint160(uint256(vm.load(address(reg), slot)))), part2, "the ekPtr slot");
        vm.store(address(reg), slot, bytes32(0));
        vm.expectRevert(IPqzToken.PqzVerdictRejected.selector);
        t.mtxConfidentialTransferSingle(a, VPROOF, _pqAuth(), "", sv);
        reg.cacheExpandedKey(kind, _pk(kind, 70), 2);
        address again = IUARegistry(address(reg)).expandedKeyOf(v)[2];
        assertEq(again.code, part2.code, "the same part again");
        t.mtxConfidentialTransferSingle(a, VPROOF, _pqAuth(), "", sv);
    }

    uint256 internal constant P256_SK = 0x5A3B1E;
    uint256 internal constant N_P256 = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;

    /// `p256` (0x0101): low-s `r ‖ s` over sha256(`m`).
    function _p256(bytes32 m) internal pure returns (bytes memory) {
        (bytes32 r, bytes32 s_) = vm.signP256(P256_SK, sha256(abi.encodePacked(m)));
        if (uint256(s_) > N_P256 / 2) s_ = bytes32(N_P256 - uint256(s_));
        return abi.encodePacked(r, s_);
    }

    /// The `p256` UA of `P256_SK`, registered with its real PoP (the registration digest, as `SdkGasOps._sgRegisterOn`).
    function _p256UA() internal returns (bytes32 ua) {
        (uint256 x, uint256 y) = vm.publicKeyP256(P256_SK);
        bytes memory k = abi.encodePacked(x, y);
        ua = UAKinds.uaOf(UAKinds.P256, k);
        IUARegistry.UAAttrs memory none;
        bytes32 d =
            UAKinds.registrationDigest(ua, UAKinds.P256, 0, UAKinds.kemRecordHash(ua, 0, UAKinds.kemPk(none.kem)), 0);
        assertEq(
            reg.register(UAKinds.P256, k, none, _p256(UAKinds.uaMessage(UAKinds.P256, UAKinds.PURPOSE_POP_V2, d)), ""),
            ua
        );
    }

    /// The 2-of-3 `msig` of `fndsa512`, `slhdsa128s` and `p256`, every slot accepted (the PQ two by the registration's `pop`,
    /// `p256` by `acceptMembership` with its real signature); its members (kinds, ids) in key-data order.
    function _msig3() internal returns (bytes32 ms, uint16[3] memory ks, bytes32[3] memory ids) {
        ids = [_pqUA(UAKinds.FNDSA512, 80), _pqUA(UAKinds.SLHDSA128S, 81), _p256UA()];
        ks = [UAKinds.FNDSA512, UAKinds.SLHDSA128S, UAKinds.P256];
        // the key data sorted by id: `u16 threshold ‖ u16 count ‖ count × (u16 kind ‖ bytes32 id ‖ u16 weight)`
        for (uint256 i = 1; i < 3; ++i) {
            for (uint256 j = i; j > 0 && ids[j - 1] > ids[j]; --j) {
                (ids[j - 1], ids[j], ks[j - 1], ks[j]) = (ids[j], ids[j - 1], ks[j], ks[j - 1]);
            }
        }
        bytes memory d = abi.encodePacked(uint16(2), uint16(3));
        IUARegistry.MemberSig[] memory pop = new IUARegistry.MemberSig[](2);
        uint256 n;
        uint16 pIdx;
        for (uint256 i; i < 3; ++i) {
            d = abi.encodePacked(d, ks[i], ids[i], uint16(1));
            if (ks[i] == UAKinds.P256) pIdx = uint16(i);
            else pop[n++] = IUARegistry.MemberSig(uint16(i), new IUARegistry.InnerSig[](0), _sig(ks[i], POP));
        }
        ms = UACall.register(reg, UAKinds.MSIG, d, UACall.attrs("", 0, ""), abi.encode(pop), "");
        bytes32 acc = UAKinds.memberDigest(
            ms, UAKinds.uaMessage(UAKinds.MSIG, UAKinds.PURPOSE_MEMBERSHIP, UAKinds.membershipDigest(ms, ids[pIdx]))
        );
        reg.acceptMembership(
            ms,
            IUARegistry.MemberSig(
                pIdx, new IUARegistry.InnerSig[](0), _p256(UAKinds.uaMessage(UAKinds.P256, UAKinds.PURPOSE_MEMBER, acc))
            )
        );
        for (uint256 i; i < 3; ++i) {
            assertTrue(IUARegistry(address(reg)).memberAccepted(ms, i), "every slot accepted");
        }
    }

    /// The `fndsa512` and `p256` members' signatures over the member digest `md` (index order); `fAt` the `fndsa512` one's.
    function _fp(uint16[3] memory ks, bytes32[3] memory ids, bytes32 md)
        internal
        view
        returns (IUARegistry.MemberSig[] memory m, uint256 fAt)
    {
        m = new IUARegistry.MemberSig[](2);
        uint256 n;
        for (uint256 i; i < 3; ++i) {
            if (ks[i] == UAKinds.SLHDSA128S) continue;
            if (ks[i] == UAKinds.FNDSA512) fAt = n;
            bytes memory sig = ks[i] == UAKinds.P256
                ? _p256(UAKinds.uaMessage(UAKinds.P256, UAKinds.PURPOSE_MEMBER, md))
                : _signed(ks[i], 80, ids[i], UAKinds.PURPOSE_MEMBER, md);
            m[n++] = IUARegistry.MemberSig(uint16(i), new IUARegistry.InnerSig[](0), sig);
        }
    }

    /// A 2-of-3 `msig` of `fndsa512`, `slhdsa128s` and `p256` (`_msig3`): strict at init, a proposal and its confirm; a
    /// verdict the `fndsa512` and `p256` members sign lands; the `fndsa512` member's signature alone is refused.
    function test_verifierKind_msigOfNewKinds_lands() public {
        (bytes32 ms, uint16[3] memory ks, bytes32[3] memory ids) = _msig3();
        _capWithRoom();
        _strictAccepted(ms, "2-of-3 fndsa512, slhdsa128s, p256");
        (NormalPqzToken t, IPqzToken.PqzTransferArgs memory a, IPqzToken.PqzSignedVerdict memory sv) = _landing(ms);
        bytes32 md = UAKinds.memberDigest(
            ms, UAKinds.uaMessage(UAKinds.MSIG, UAKinds.PURPOSE_PQZ_VERDICT, _verdictDigest(address(t), sv.pqzVerdict))
        );
        uint256 fAt;
        (sv.sig.members, fAt) = _fp(ks, ids, md);
        uint256 snap = vm.snapshotState();
        IPqzToken.PqzSignedVerdict memory one; // a fresh struct (memory structs alias)
        one.pqzVerdict = sv.pqzVerdict;
        one.sig.members = new IUARegistry.MemberSig[](1);
        one.sig.members[0] = sv.sig.members[fAt];
        vm.expectRevert(IPqzToken.PqzVerdictRejected.selector);
        t.mtxConfidentialTransferSingle(a, VPROOF, _pqAuth(), "", one);
        vm.revertToState(snap);
        t.mtxConfidentialTransferSingle(a, VPROOF, _pqAuth(), "", sv);
    }

    // ------------------------------------------------------------------ the bound

    /// A derived single key at the edge: its cap such that the left side equals `cap` (accepted) and one more
    /// (refused `PqzVerifierGas`), at init, a proposal and a confirm.
    function _edge(uint16 kind) internal returns (bytes32 id, uint256 w) {
        id = keccak256(abi.encode("edge", kind));
        _asKind(id, kind);
        if (kind == UAKinds.SLHDSA128S) _capWithRoom();
        w = _wFor(_cap() - 5_000 - PqzSet.PQZ_VERIFIER_REST_GAS - (16 + PqzCore.SIG_EXEC_GAS) * _a(kind));
        _capOf(kind, w);
        assertTrue(_fits(w, _a(kind), _cap()), "the control fits exactly");
        assertFalse(_fits(w + 1, _a(kind), _cap()), "one more does not");
    }

    function test_verifierBound_overCap_refused_init() public {
        (bytes32 id, uint256 w) = _edge(UAKinds.MLDSA65);
        (bool ok, bytes memory err) = _init(id);
        assertTrue(ok, string.concat("at the cap: ", vm.toString(err)));
        _capOf(UAKinds.MLDSA65, w + 1);
        (ok, err) = _init(id);
        assertFalse(ok, "over the cap");
        assertEq(err, _gasErr());
    }

    function test_verifierBound_overCap_refused_propose() public {
        (bytes32 id, uint256 w) = _edge(UAKinds.FNDSA1024);
        (bool ok, bytes memory err,) = _propose(id);
        assertTrue(ok, string.concat("at the cap: ", vm.toString(err)));
        _capOf(UAKinds.FNDSA1024, w + 1);
        (ok, err,) = _propose(id);
        assertFalse(ok, "over the cap");
        assertEq(err, _gasErr());
    }

    function test_verifierBound_overCap_refused_confirm() public {
        (bytes32 id, uint256 w) = _edge(UAKinds.SLHDSA128S);
        (bool ok, bytes memory err) = _confirm(id);
        assertTrue(ok, string.concat("at the cap: ", vm.toString(err)));
        (bool p,, NormalPqzToken t) = _propose(id);
        assertTrue(p, "the proposal at the cap");
        _capOf(UAKinds.SLHDSA128S, w + 1); // the cap rose between the proposal and the confirm
        vm.warp(block.timestamp + NOTICE);
        vm.expectRevert(_gasErr());
        this.proposeExt(t, id);
    }

    /// The second inequality decides: a registry whose `txGasCap` is `REST_FLOOR + 64 · A` (accepted) and one gas lower (refused),
    /// the first inequality holding in both (a cheap check, a large signature).
    function test_verifierBound_floorLine_refused() public {
        bytes32 id = keccak256("floor line");
        _asKind(id, UAKinds.SLHDSA128S);
        _capOf(UAKinds.SLHDSA128S, 1_000);
        uint256 c = PqzSet.PQZ_VERIFIER_REST_FLOOR_GAS + 64 * _a(UAKinds.SLHDSA128S);
        vm.mockCall(address(reg), abi.encodeCall(IUARegistry.txGasCap, ()), abi.encode(uint64(c)));
        assertTrue(_fits(1_000, _a(UAKinds.SLHDSA128S), c) && !_fits(1_000, _a(UAKinds.SLHDSA128S), c - 1));
        (bool ok, bytes memory err) = _init(id);
        assertTrue(ok, string.concat("at REST_FLOOR + 64 A: ", vm.toString(err)));
        vm.mockCall(address(reg), abi.encodeCall(IUARegistry.txGasCap, ()), abi.encode(uint64(c - 1)));
        (ok, err) = _init(id);
        assertFalse(ok, "one below");
        assertEq(err, _gasErr());
    }

    /// Review B-1, set-sensitive: a 2-of-2 of `slhdsa128s` and a native EOA (`A` = 9,280) at its real cap: refused at
    /// `n2560-kmax16384`, where step A with a pass delivery and that verdict is over 2^24 (the figure before the review,
    /// 16,156,000 + 593,920, admitted it), accepted at the other sets.
    function test_verifierBound_slhdsaAndEoa_line2() public {
        _capOf(UAKinds.SLHDSA128S, 1_400_000);
        bytes32 ms = keccak256("2-of-2 slhdsa128s, EOA");
        _asMsig(
            ms, 2, _k3(UAKinds.SLHDSA128S, UAKinds.EVM_EOA, UAKinds.EVM_EOA), _i3("slh", vB, vA), _a3(true, true, false)
        );
        if (_n2560()) _strictRefused(ms, _gasErr(), "n2560");
        else _strictAccepted(ms, "the other sets");
    }

    /// R2: `W` sums the dearest minimal authorizing set. Two members each fitting alone whose dearest pair does not:
    /// refused (the cheapest pair would fit); the threshold one lower: accepted (every member together would not fit); a
    /// member that cannot sign (not accepted) and does not fit alone, added: still accepted.
    function test_verifierBound_msig_sumsDearestQuorum() public {
        uint256 b = _cap() - PqzSet.PQZ_VERIFIER_REST_GAS;
        (uint256 big, uint256 small) = (b * 55 / 100, b * 5 / 100);
        _capOf(UAKinds.P256, big);
        _capOf(UAKinds.SECP256K1, big);
        _capOf(UAKinds.WEBAUTHN_P256, small);
        uint16[] memory k = _k3(UAKinds.P256, UAKinds.SECP256K1, UAKinds.WEBAUTHN_P256);
        bytes32[] memory ids = _i3("p", "s", "w");
        bytes32 two = keccak256("2-of-3");
        _asMsig(two, 2, k, ids, _a3(true, true, true));
        _strictRefused(two, _gasErr(), "the dearest pair over");
        bytes32 one = keccak256("1-of-3");
        _asMsig(one, 1, k, ids, _a3(true, true, true));
        _strictAccepted(one, "the dearest single fits");
        uint16[] memory k4 = new uint16[](4);
        bytes32[] memory ids4 = new bytes32[](4);
        IUARegistry.MsigStructure memory m;
        m.threshold = 1;
        m.members = new IUARegistry.MsigMember[](4);
        for (uint256 i; i < 3; ++i) {
            (k4[i], ids4[i]) = (k[i], ids[i]);
        }
        (k4[3], ids4[3]) = (UAKinds.MLDSA65, keccak256("dear"));
        _capOf(UAKinds.MLDSA65, b);
        bytes32 withDear = keccak256("1-of-3 + an unaccepted dear member");
        _asKind(withDear, UAKinds.MSIG);
        for (uint256 i; i < 4; ++i) {
            m.members[i] = IUARegistry.MsigMember(k4[i], ids4[i], 1);
        }
        _signs(address(reg), withDear, 7);
        vm.mockCall(address(reg), abi.encodeCall(IUARegistry.msigOf, (withDear)), abi.encode(m));
        _strictAccepted(withDear, "an unaccepted dear member adds nothing");
    }

    /// A proposal that passed, its `msig` grown (threshold raised) before the confirm: refused at the confirm; the
    /// control, the `msig` unchanged, lands.
    function test_verifierBound_confirm_afterMsigGrew_refused() public {
        uint256 b = _cap() - PqzSet.PQZ_VERIFIER_REST_GAS;
        _capOf(UAKinds.P256, b * 55 / 100);
        _capOf(UAKinds.SECP256K1, b * 55 / 100);
        bytes32 ms = keccak256("grows");
        uint16[] memory k = _k3(UAKinds.P256, UAKinds.SECP256K1, UAKinds.EVM_EOA);
        bytes32[] memory ids = _i3("p", "s", vB);
        _asMsig(ms, 1, k, ids, _a3(true, true, true));
        (bool ok, bytes memory err) = _confirm(ms);
        assertTrue(ok, string.concat("the control: ", vm.toString(err)));
        (bool p,, NormalPqzToken t) = _propose(ms);
        assertTrue(p, "the proposal");
        _asMsig(ms, 2, k, ids, _a3(true, true, true));
        vm.warp(block.timestamp + NOTICE);
        vm.expectRevert(_gasErr());
        this.proposeExt(t, ms);
    }

    /// `cap` is the registry's `txGasCap()`: a shape at line 1's edge under the fixture's 2^24 accepted, refused under a
    /// registry answering one gas less.
    function test_verifierBound_capFromRegistry() public {
        bytes32 id = keccak256("cap from registry");
        _asKind(id, UAKinds.MLDSA65);
        uint256 w =
            _wFor((1 << 24) - 5_000 - PqzSet.PQZ_VERIFIER_REST_GAS - (16 + PqzCore.SIG_EXEC_GAS) * _a(UAKinds.MLDSA65));
        _capOf(UAKinds.MLDSA65, w);
        assertEq(_cap(), 1 << 24, "the fixture's cap");
        assertTrue(
            _fits(w, _a(UAKinds.MLDSA65), 1 << 24) && !_fits(w, _a(UAKinds.MLDSA65), (1 << 24) - 1), "the figures"
        );
        (bool ok, bytes memory err) = _init(id);
        assertTrue(ok, string.concat("under 2^24: ", vm.toString(err)));
        vm.mockCall(address(reg), abi.encodeCall(IUARegistry.txGasCap, ()), abi.encode(uint64((1 << 24) - 1)));
        (ok, err) = _init(id);
        assertFalse(ok, "under 2^24 - 1");
        assertEq(err, _gasErr());
    }

    /// `id` (reported as `kind` by the fixture's registry) held by the predecessor generation `h`, the fixture's registry the
    /// second of the line.
    function _heldBy(address h, bytes32 id, uint16 kind) internal {
        _asKind(id, kind);
        vm.etch(h, hex"00");
        vm.mockCall(h, abi.encodeCall(IUARegistry.kindOf, (id)), abi.encode(kind));
        vm.mockCall(h, abi.encodeCall(IUARegistry.holderOf, (id)), abi.encode(h, kind, address(0)));
        vm.mockCall(h, abi.encodeCall(IUARegistry.generation, ()), abi.encode(uint8(1)));
        vm.mockCall(address(reg), abi.encodeCall(IUARegistry.holderOf, (id)), abi.encode(h, kind, address(0)));
        vm.mockCall(address(reg), abi.encodeCall(IUARegistry.generation, ()), abi.encode(uint8(2)));
    }

    function _capAt(address h, uint16 kind, uint256 cap) internal {
        vm.mockCall(h, abi.encodeCall(IUARegistry.verifyCap, (kind)), abi.encode(uint64(cap)));
    }

    /// The registry's own figure for a record the generation below holds (`UARegistryRegLib._slotCap`), written apart: the
    /// holder's `w`, the hand-off's hold and one hop of the walk; `own` its verify-only cap here (0: the kind is not carried)
    /// and the reads before it.
    function _handed(uint256 w, uint256 own) internal pure returns (uint256) {
        return w + w / 63 + 5_000 + 13_100 + (own == 0 ? 0 : own + 60_000);
    }

    /// Review E-1 (CTR-PQZ-0028): `kindOf` answers for the whole line, `verifyCap` for this generation only: a verifier (a
    /// single key) another generation holds is bounded at its holder's cap with the hand-off, never at 0. At the holder's cap
    /// that fits exactly it is accepted, one gas more `PqzVerifierGas` at init, a proposal and a confirm; carried here
    /// verify-only, this generation's cap and reads are added (the holder is the fallback).
    function test_verifierBound_predecessorHeldKey() public {
        address h = address(0x6E41);
        uint16 k = UAKinds.MLDSA87;
        bytes32 id = keccak256("held by generation 1");
        _heldBy(h, id, k);
        for (uint256 i; i < 2; ++i) {
            uint256 own = i == 0 ? 0 : 250_000;
            _capOf(k, own);
            uint256 room = _cap() - PqzSet.PQZ_VERIFIER_REST_GAS - (16 + PqzCore.SIG_EXEC_GAS) * _a(k) - 5_000;
            uint256 cap = room * 63 / 64 * 63 / 64 - own - 100_000; // below the edge, then up to it
            while (_fits(_handed(cap + 1, own), _a(k), _cap())) ++cap;
            _capAt(h, k, cap);
            _strictAccepted(id, "at the holder's edge");
            (bool p,, NormalPqzToken t) = _propose(id);
            assertTrue(p, "the proposal at the edge");
            _capAt(h, k, cap + 1);
            _strictRefused(id, _gasErr(), "one gas more at the holder");
            vm.warp(block.timestamp + NOTICE);
            vm.expectRevert(_gasErr());
            this.proposeExt(t, id);
        }
    }

    /// Review E-1: the same for an `msig`: a member the predecessor holds counts the holder's figure, and an `msig` the
    /// predecessor holds is bounded whole there (its members' caps are that generation's), then handed off.
    function test_verifierBound_predecessorHeldMsig() public {
        address h = address(0x6E42);
        uint16 k = UAKinds.MLDSA87;
        bytes32 m = keccak256("member of generation 1");
        _heldBy(h, m, k);
        _capOf(k, 0);
        bytes32 ms = keccak256("2-of-3, a member below");
        _capOf(UAKinds.SECP256K1, 10_000);
        _asMsig(ms, 2, _k3(UAKinds.SECP256K1, k, UAKinds.EVM_EOA), _i3("s", m, vB), _a3(true, true, true));
        _capAt(h, k, 1_000_000);
        _strictAccepted(ms, "a cheap member below");
        _capAt(h, k, _cap() - PqzSet.PQZ_VERIFIER_REST_GAS);
        _strictRefused(ms, _gasErr(), "a dear member below");

        bytes32 held = keccak256("an msig of generation 1");
        _asMsig(held, 1, _k3(UAKinds.SECP256K1, k, UAKinds.EVM_EOA), _i3("s", m, vB), _a3(true, true, true));
        _heldBy(h, held, UAKinds.MSIG);
        vm.mockCall(h, abi.encodeCall(IUARegistry.msigOf, (held)), abi.encode(reg.msigOf(held)));
        _signs(h, held, 7);
        vm.mockCall(
            h, abi.encodeCall(IUARegistry.holderOf, (bytes32("s"))), abi.encode(h, UAKinds.SECP256K1, address(0))
        );
        _capAt(h, UAKinds.MSIG, 12_000_000);
        _capAt(h, UAKinds.SECP256K1, 10_000);
        _capAt(h, k, 1_000_000);
        _strictAccepted(held, "its members cheap there");
        _capAt(h, k, _cap() - PqzSet.PQZ_VERIFIER_REST_GAS);
        _strictRefused(held, _gasErr(), "its member dear there, not read here");
    }

    /// The figures of the line's terms are the registry's (`UARegistryRegLib`), as `_handed` writes them.
    function test_verifierBound_lineTerms_areTheRegistrys() public pure {
        assertEq(PqzCore.LINE_HOP_GAS, UARegistryRegLib.LINE_HOP_GAS);
        assertEq(PqzCore.VO_READ_GAS, UARegistryRegLib.VO_READ_GAS);
        assertEq(_handed(0, 0), 5_000 + UARegistryRegLib.LINE_HOP_GAS);
        assertEq(_handed(0, 1), 5_001 + UARegistryRegLib.LINE_HOP_GAS + UARegistryRegLib.VO_READ_GAS);
    }

    /// The read that is not strict: the shapes the token froze before this task are the same hashes (pinned at the
    /// task's parent commit); a verifier whose `msig` grew past the bound after its assignment answers a debit
    /// `PqzVerifierChanged()`, never the bound's error; a verifier that still fits keeps landing.
    function test_verifierShape_nonStrict_unchanged() public {
        NormalPqzToken t = _tok(factory, vA);
        assertEq(_shapeOf(t, vA), SHAPE_EOA, "a native id's shape");
        bytes32 id = keccak256("mldsa65 shape");
        _asKind(id, UAKinds.MLDSA65);
        _capOf(UAKinds.MLDSA65, 200_000);
        assertEq(_shapeOf(_tok(factory, id), id), SHAPE_MLDSA65, "a derived key's shape");
        bytes32 ms = keccak256("msig shape");
        _capOf(UAKinds.SECP256K1, 10_000);
        uint16[] memory k = _k3(UAKinds.EVM_EOA, UAKinds.SECP256K1, UAKinds.MLDSA65);
        bytes32[] memory ids = _i3(vB, keccak256("s"), keccak256("m"));
        _asMsig(ms, 2, k, ids, _a3(true, true, false));
        NormalPqzToken tm = _tok(factory, ms);
        assertEq(_shapeOf(tm, ms), SHAPE_MSIG, "an msig's shape");
        // the msig grows past the bound after its assignment: the debit reads the shape only
        _shieldOn(tm, alice, 10);
        vm.mockCall(address(reg), abi.encodeWithSelector(IUARegistry.requireAuthorized.selector, ms), "");
        (IPqzToken.PqzTransferArgs memory a, bytes memory st) = _op1Of(tm, alice, bob, 5, true);
        IPqzToken.PqzSignedVerdict memory sv;
        sv.pqzVerdict = _verdict(tm, st, VPROOF);
        uint256 snap = vm.snapshotState();
        tm.mtxConfidentialTransferSingle(a, VPROOF, _pqAuth(), "", sv); // still fits: lands
        vm.revertToState(snap);
        _capOf(UAKinds.MLDSA65, _cap()); // a cap no quorum fits, the structure unchanged: the shape unchanged, lands
        tm.mtxConfidentialTransferSingle(a, VPROOF, _pqAuth(), "", sv);
        vm.revertToState(snap);
        _asMsig(ms, 3, k, ids, _a3(true, true, true)); // grown: threshold and acceptance
        vm.expectRevert(IPqzToken.PqzVerifierChanged.selector);
        tm.mtxConfidentialTransferSingle(a, VPROOF, _pqAuth(), "", sv);
    }

    /// R2-1: the shape's preimage written in one buffer is the one `bytes.concat` grew slot by slot, for every size, kind of
    /// member and set of signing slots, read `strict` or not: no stored shape moves.
    function test_verifierShape_oneBuffer_sameHash() public {
        uint256[5] memory ns = [uint256(1), 2, 16, 128, 256];
        for (uint256 i; i < 5; ++i) {
            for (uint256 j; j < 4; ++j) {
                bytes32 ms = keccak256(abi.encode("shape", i, j));
                _many(ms, 3, ns[i], j); // none, all, every other, a scattered set of signing slots
                bytes32 want = _concatShape(ms);
                assertEq(PqzCore.verifierShape(address(reg), ms, false), want, vm.toString(ns[i]));
                assertEq(PqzCore.verifierShape(address(reg), ms, true), want, "strict");
            }
        }
    }

    /// An `msig` of `n` slots, native (one with code) and derived in turn, the signing set by `j`.
    function _many(bytes32 ms, uint16 threshold, uint256 n, uint256 j) internal {
        (uint16[] memory kinds, bytes32[] memory ids, bool[] memory yes) =
            (new uint16[](n), new bytes32[](n), new bool[](n));
        for (uint256 i; i < n; ++i) {
            bytes32 x = keccak256(abi.encode(ms, i));
            (kinds[i], ids[i]) = i % 3 == 2 ? (UAKinds.MLDSA65, x) : (UAKinds.EVM_EOA, x >> 96);
            yes[i] = j == 1 || (j == 2 && i % 2 == 0) || (j == 3 && uint256(x) % 3 == 0);
        }
        _asMsig(ms, threshold, kinds, ids, yes);
    }

    /// The construction before R2-1, the flag of each slot from `msigStateOf`.
    function _concatShape(bytes32 v) internal view returns (bytes32) {
        IUARegistry.MsigStructure memory m = IUARegistry(address(reg)).msigOf(v);
        (, uint256 en, uint256 acc) = IUARegistry(address(reg)).msigStateOf(v);
        bytes memory h = abi.encode(UAKinds.MSIG, m.threshold, m.members.length);
        for (uint256 i; i < m.members.length; ++i) {
            IUARegistry.MsigMember memory x = m.members[i];
            bytes32 code;
            if (x.kind == UAKinds.EVM_EOA) {
                code = address(uint160(uint256(x.id))).codehash;
                if (code == 0) code = keccak256("");
            }
            h = bytes.concat(h, abi.encode(x.kind, x.id, x.weight, code, en & acc & (1 << i) != 0));
        }
        return keccak256(h);
    }

    /// R2-1: every slot counts in the bound, signing or not: a 1-of-n whose one signer fits with few slots and is over with
    /// 256, refused `PqzVerifierGas` at init, a proposal and the confirm of an `msig` that grew; at the exact edge accepted.
    function test_verifierBound_everySlotCounts() public {
        uint256 t = _cap() - 5_000 - PqzSet.PQZ_VERIFIER_REST_GAS - (16 + PqzCore.SIG_EXEC_GAS) * _a(UAKinds.MLDSA65);
        uint256 fix = 45_000 + 3_500 + 256 * PqzCore.MSIG_SLOT_GAS;
        uint256 c = t * 63 / 64 - fix;
        while (_fits(c + fix + (c - NATIVE_W) / 63, _a(UAKinds.MLDSA65), _cap())) ++c;
        while (!_fits(c + fix + (c - NATIVE_W) / 63, _a(UAKinds.MLDSA65), _cap())) --c;
        bytes32 ms = keccak256("1-of-256, one signs");
        _oneSigns(ms, 256);
        _capOf(UAKinds.MLDSA65, c);
        _strictAccepted(ms, "256 slots at the edge");
        _capOf(UAKinds.MLDSA65, c + 1);
        _strictRefused(ms, _gasErr(), "256 slots, one gas over");
        _oneSigns(ms, 255);
        (bool p,, NormalPqzToken tk) = _propose(ms);
        assertTrue(p, "one slot fewer fits");
        _oneSigns(ms, 256);
        vm.warp(block.timestamp + NOTICE);
        vm.expectRevert(_gasErr());
        this.proposeExt(tk, ms); // the confirm
    }

    function _oneSigns(bytes32 ms, uint256 n) internal {
        (uint16[] memory kinds, bytes32[] memory ids, bool[] memory yes) =
            (new uint16[](n), new bytes32[](n), new bool[](n));
        for (uint256 i; i < n; ++i) {
            (kinds[i], ids[i]) = (UAKinds.EVM_EOA, bytes32(uint256(0xE0A00 + i)));
        }
        (kinds[1], ids[1], yes[1]) = (UAKinds.MLDSA65, keccak256("the signer"), true);
        _asMsig(ms, 1, kinds, ids, yes);
    }

    // the shapes `PqzCore.verifierShape` froze at the task's parent commit (ba8f1396b), read by a probe there
    bytes32 internal constant SHAPE_EOA = 0x35ed5c6b6645257abacfc239a9fed3fc7c936ba7a6e3ff7b5e51faf59a2c55cd;
    bytes32 internal constant SHAPE_MLDSA65 = 0xbd987ad6ccdb7c7567f7335ea839f95dc944431abcf935b6924f70215963db73;
    bytes32 internal constant SHAPE_MSIG = 0x4d72a19de9e6a30a2195d00698fd5e7a99cb6c81df362539170d06b39a160584;

    /// The token's stored `pqzVerifierShape`: the slot after the one holding `pqzVerifierUA` (`PqzCore.PqzStorage`).
    function _shapeOf(NormalPqzToken t, bytes32 v) internal view returns (bytes32) {
        for (uint256 i; i < 40; ++i) {
            if (vm.load(address(t), bytes32(uint256(PqzCore._STORAGE) + i)) == v) {
                return vm.load(address(t), bytes32(uint256(PqzCore._STORAGE) + i + 1));
            }
        }
        revert("no verifier slot");
    }

    function _n2560() internal pure returns (bool) {
        return keccak256(bytes(PqzSet.NAME)) == keccak256("n2560-kmax16384");
    }

    /// The outcome table written per set (controller call T24c-2, measured `REST` / `REST_FLOOR`): every row accepted but
    /// `mldsa87` at its Solidity (cache) cap, refused at the three sets with a pool (n2048, n2304, n2560) and accepted at
    /// n2816, and `slhdsa128s` refused at n2560 by line 2 (its 8,064 B; the L2 review's figures, 2026-12-19); the cached
    /// `mldsa65` refused at n2560 by line 1 since `REST` took its retention and margin (re-review R2-1); the 2-of-3
    /// cached `mldsa65` refused at every set.
    function _wantAccepted(uint256 i, uint256 j) internal pure returns (bool) {
        bytes32 n = keccak256(bytes(PqzSet.NAME));
        bool pool =
            n == keccak256("n2048-kmax1024") || n == keccak256("n2304-kmax4096") || n == keccak256("n2560-kmax16384");
        require(pool || n == keccak256("n2816-kmax65536"), "a set without its written row");
        return !(i == 5 && j == 0 && pool) && !(i == 0 && _n2560()) && !(i == 4 && j == 0 && _n2560());
    }

    /// Set-sensitive: for each single-key kind at its Solidity cap (the Change's table) and at a precompile-path cap,
    /// and for a 2-of-3 cached `mldsa65`, the strict outcome at this set equals the table written per set
    /// (`_wantAccepted`) and the Change's arithmetic over this set's `REST` / `REST_FLOOR`, logged as a row of the
    /// Re-review R2-1 (3): line 1 counts the verdict's signature copies beside its calldata, `(16 + SIG_EXEC_GAS)` a byte of `A`.
    /// A single cached `mldsa65` at the largest cap the bound admits is accepted, one gas more refused (`16 A` alone would admit
    /// `SIG_EXEC_GAS` x 3,520 more).
    function test_verifierBound_sigCopiesCount() public {
        uint256 a = _a(UAKinds.MLDSA65);
        uint256 c = (_cap() - 5_000 - PqzSet.PQZ_VERIFIER_REST_GAS - (16 + PqzCore.SIG_EXEC_GAS) * a) * 63 / 64;
        while (_fits(c + 1, a, _cap())) ++c;
        while (!_fits(c, a, _cap())) --c;
        _capOf(UAKinds.MLDSA65, c);
        bytes32 id = keccak256("mldsa65 at the edge");
        _asKind(id, UAKinds.MLDSA65);
        (bool ok,) = _init(id);
        assertTrue(ok, "at the edge: accepted");
        _capOf(UAKinds.MLDSA65, c + 1);
        id = keccak256("mldsa65 one gas over");
        _asKind(id, UAKinds.MLDSA65);
        bytes memory err;
        (ok, err) = _init(id);
        assertFalse(ok, "one gas over: refused");
        assertEq(err, _gasErr());
    }

    /// outcome table.
    function test_verifierBound_thisSet() public {
        uint16[6] memory k = [
            UAKinds.SLHDSA128S, UAKinds.FNDSA512, UAKinds.MLDSA44, UAKinds.FNDSA1024, UAKinds.MLDSA65, UAKinds.MLDSA87
        ];
        uint256[6] memory sol = [uint256(1_400_000), 2_500_000, 4_250_000, 5_250_000, 5_950_000, 8_850_000];
        uint256[6] memory pre = [uint256(1_400_000), 2_500_000, 200_000, 5_250_000, 200_000, 250_000];
        for (uint256 i; i < 6; ++i) {
            for (uint256 j; j < 2; ++j) {
                uint256 w = j == 0 ? sol[i] : pre[i];
                bytes32 id = keccak256(abi.encode("this set", i, j));
                _asKind(id, k[i]);
                _capOf(k[i], w);
                bool want = _wantAccepted(i, j);
                assertEq(want, _fits(w, _a(k[i]), _cap()), "the written row is the arithmetic's");
                (bool ok, bytes memory err) = _init(id);
                assertEq(ok, want, string.concat("kind ", vm.toString(k[i]), j == 0 ? " solidity" : " precompile"));
                if (!ok) assertEq(err, _gasErr());
                emit log_named_string(
                    string.concat(
                        "VBOUND ",
                        PqzSet.NAME,
                        " | ",
                        vm.toString(k[i]),
                        j == 0 ? " solidity " : " precompile ",
                        vm.toString(w)
                    ),
                    want ? "accepted" : "refused"
                );
            }
        }
        _capOf(UAKinds.MLDSA65, 5_950_000);
        bytes32 ms = keccak256("2-of-3 cached mldsa65");
        _asMsig(
            ms, 2, _k3(UAKinds.MLDSA65, UAKinds.MLDSA65, UAKinds.MLDSA65), _i3("1", "2", "3"), _a3(true, true, true)
        );
        uint256 wm = 2 * 5_950_000 + 2 * 45_000 + 3_500 + 3 * PqzCore.MSIG_SLOT_GAS + (5_950_000 - NATIVE_W) / 63;
        bool wantM = false;
        assertEq(wantM, _fits(wm, 2 * _a(UAKinds.MLDSA65), _cap()), "the written row is the arithmetic's");
        (bool okM,) = _init(ms);
        assertEq(okM, wantM, "2-of-3 cached mldsa65");
        emit log_named_string(
            string.concat("VBOUND ", PqzSet.NAME, " | 2-of-3 mldsa65 ", vm.toString(wm)), wantM ? "accepted" : "refused"
        );
    }
}
