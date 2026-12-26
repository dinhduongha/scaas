// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {UARegistry} from "../../src/ua/UARegistry.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {MldsaVerifier} from "../../src/ua/MlDsa.sol";
import {FndsaVerifier} from "../../src/ua/FnDsa.sol";
import {SlhdsaVerifier} from "../../src/ua/SlhDsa.sol";
import {PqUA} from "../../src/ua/PqUA.sol";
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
import {UARegistryBase} from "./UARegistryBase.sol";
import {UACall} from "./UACall.sol";

/// CLI-SDK-0030's Changes of 2026-12-13, ZAP-0077 (zether-pool L4 Task 10 (5)): until the user confirms its send, a write of a
/// registration leaves the device with fresh random bytes in each signature's place, of the longest signature of the kind.
/// The client reads one revert as "only the signature is missing": `UAPoP()` of `register` and `registerWebAuthn`,
/// `UAUnauthorized(ua)` of `setPaymentKemKey` and of a `setKemKey` of version 1 or above. Pinned here for every single-key
/// kind on its real verifier, the same arguments with the signature as the control. The `msig` writes too, a placeholder in
/// each member's place: `UAPoP()` of `registerMsig`, `UAUnauthorized(ua)` of `acceptMembership` and `updateMsig`. UNAUDITED.
contract UARegistryPlaceholderTest is UARegistryBase {
    uint256 internal constant KEY = 0xA11CE;
    uint256 internal constant ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551;

    string internal sj;
    string internal pj;

    function setUp() public override {
        super.setUp();
        sj = vm.readFile("../vectors/ua/signatures.json");
        pj = vm.readFile("../vectors/ua/pq_signatures.json");
        reg = _deploy(REG_A, chainUidA, address(0), false, BUDGET, address(0), true, _all());
    }

    function _all() internal returns (UARegistry.KindConfig[] memory c) {
        c = new UARegistry.KindConfig[](15);
        c[0] = UARegistry.KindConfig(0x0100, address(new WebAuthnP256Verifier()), _cap(0x0100), false, 0);
        c[1] = UARegistry.KindConfig(0x0101, address(new P256Verifier()), _cap(0x0101), false, 0);
        c[2] = UARegistry.KindConfig(0x0102, address(new Ed25519Verifier()), _cap(0x0102), false, 0);
        c[3] = UARegistry.KindConfig(0x0103, address(new Bip340Verifier()), _cap(0x0103), false, 0);
        c[4] = UARegistry.KindConfig(0x0104, address(new SchnorrBn254Verifier()), _cap(0x0104), false, 0);
        c[5] = UARegistry.KindConfig(0x0105, address(new SchnorrBls12381Verifier()), _cap(0x0105), false, 0);
        c[6] = UARegistry.KindConfig(0x0106, address(new BlsMinSigBls12381Verifier()), _cap(0x0106), false, 0);
        c[7] = UARegistry.KindConfig(0x0107, address(new BlsMinSigBn254Verifier()), _cap(0x0107), false, 0);
        c[8] = UARegistry.KindConfig(0x0108, address(new Secp256k1Verifier()), 50_000, false, 0);
        c[9] = UARegistry.KindConfig(0x0141, address(new ZetherSchnorrBls12381Verifier()), 70_000, false, 0);
        c[10] = UARegistry.KindConfig(
            0x0130, address(new MldsaVerifier(0x0130, address(0), "", "", 0)), 4_250_000, false, 0
        );
        c[11] = UARegistry.KindConfig(
            0x0131, address(new MldsaVerifier(0x0131, address(0), "", "", 0)), 5_950_000, false, 0
        );
        c[12] = UARegistry.KindConfig(
            0x0132, address(new FndsaVerifier(0x0132, address(0), "", "", 0)), 2_500_000, false, 0
        );
        c[13] = UARegistry.KindConfig(0x0133, address(new SlhdsaVerifier()), 1_400_000, false, 0);
        c[14] = UARegistry.KindConfig(
            0x0135, address(new FndsaVerifier(0x0135, address(0), "", "", 0)), 5_250_000, false, 0
        );
    }

    /// `ua-rs`'s `signature_len` (`clients/ua-rs/src/verify.rs`), the placeholder's length.
    function _len(uint16 kind) internal pure returns (uint256) {
        if (kind == 0x0100) return 1_248;
        if (kind == 0x0104) return 96;
        if (kind == 0x0105 || kind == 0x0141) return 160;
        if (kind == 0x0106) return 128;
        if (kind == 0x0108) return 65;
        if (kind == 0x0130) return 2_420;
        if (kind == 0x0131) return 3_309;
        if (kind == 0x0132) return 666;
        if (kind == 0x0133) return 7_856;
        if (kind == 0x0135) return 1_280;
        return 64;
    }

    function _random(uint256 seed, uint256 n) internal pure returns (bytes memory b) {
        b = new bytes(n);
        for (uint256 i; i < n; i += 32) {
            bytes32 w = keccak256(abi.encode(seed, i));
            for (uint256 j; j < 32 && i + j < n; ++j) {
                b[i + j] = w[j];
            }
        }
    }

    /// A key the registry's own check admits: that one comes before the signature's (CTR-UA-0079).
    function _kem(uint256 seed) internal pure returns (IUARegistry.KemKey memory) {
        return UACall.kem(UACall.admitted(_random(seed, UAKinds.KEM_PK_LENGTH)));
    }

    /// Each kind's row: refused with a placeholder in both writes, taken with the vector's own PoP.
    function _row(string memory j, string memory at, uint256 seed) internal {
        uint16 kind = uint16(vm.parseJsonUint(j, string.concat(at, "kind")));
        if (kind == 0x0134) return; // verified by a chain's precompile alone: no verifier of its own here
        bytes memory k = vm.parseJsonBytes(j, string.concat(at, "keyData"));
        bytes memory pop = vm.parseJsonBytes(j, string.concat(at, "pop.sig"));
        bytes32 ua = vm.parseJsonBytes32(j, string.concat(at, "ua"));
        assertLe(pop.length, _len(kind), "a signature longer than its placeholder");
        for (uint256 p; p < PqUA.mldsaParts(kind); ++p) {
            reg.cacheExpandedKey(kind, k, p);
        }
        bytes memory r = _random(seed, _len(kind));
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAPoP.selector));
        UACall.register(reg, kind, k, _none(), r, "");
        assertEq(UACall.register(reg, kind, k, _none(), pop, ""), ua, "the control");
        IUARegistry.UASig memory s;
        s.signature = _random(seed + 1, _len(kind));
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
        reg.setPaymentKemKey(ua, 1, 1, _kem(seed), s);
        assertEq(reg.paymentKemCount(ua, 1), 0);
        if (kind < 0x0130 || kind > 0x0135 || kind == 0x0133) return; // a kind that holds no chat KEM key
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
        reg.setKemKey(ua, 1, _kem(seed), s);
    }

    uint256 internal constant NATIVE = 0xB0B;
    uint16 internal constant ML = UAKinds.MLDSA65;

    /// The two registered members of the `msig`s below: an ML-DSA-65 key (the stand-in verifier: a signature of its own
    /// message alone passes) and an `msig` of two EOAs, both slots accepted.
    function _members() internal returns (UARegistry r, bytes memory key, bytes32 inner) {
        UARegistry.KindConfig[] memory c = new UARegistry.KindConfig[](1);
        c[0] = UARegistry.KindConfig(ML, address(mock), 400_000, false, 0);
        r = _deploy(address(uint160(REG_A) + 2), chainUidA, address(0), false, BUDGET, address(0), true, c);
        key = _random(1, 1_952);
        _register(r, ML, key);
        Member[] memory m = new Member[](2);
        (m[0], m[1]) = (Member(1, _pad(vm.addr(KEY)), 1), Member(1, _pad(vm.addr(NATIVE)), 1));
        bytes memory d = _msigKey(2, m);
        inner = r.registerMsig(UACall.structure(d), _none(), new IUARegistry.MemberSig[](0), "");
        r.acceptMembership(inner, _acceptEoaSig(d, KEY));
        r.acceptMembership(inner, _acceptEoaSig(d, NATIVE));
    }

    /// The inner `msig`'s slot `i` over `typed`, its two EOAs in their order.
    function _innerSlot(uint16 i, bytes32 typed) internal pure returns (IUARegistry.MemberSig memory m) {
        (uint256 a, uint256 b) = vm.addr(KEY) < vm.addr(NATIVE) ? (KEY, NATIVE) : (NATIVE, KEY);
        m.index = i;
        m.members = new IUARegistry.InnerSig[](2);
        m.members[0] = IUARegistry.InnerSig(0, _ecdsa(a, typed));
        m.members[1] = IUARegistry.InnerSig(1, _ecdsa(b, typed));
    }

    /// `m` with fresh random bytes of its length in each signature's place, a slot's and an inner member's.
    function _blank(IUARegistry.MemberSig memory m, uint256 seed)
        internal
        pure
        returns (IUARegistry.MemberSig memory b)
    {
        (b.index, b.sig) = (m.index, _random(seed, m.sig.length));
        b.members = new IUARegistry.InnerSig[](m.members.length);
        for (uint256 i; i < m.members.length; ++i) {
            b.members[i] = IUARegistry.InnerSig(m.members[i].index, _random(seed + i + 7, m.members[i].sig.length));
        }
    }

    function _blanks(IUARegistry.MemberSig[] memory m, uint256 seed)
        internal
        pure
        returns (IUARegistry.MemberSig[] memory b)
    {
        b = new IUARegistry.MemberSig[](m.length);
        for (uint256 i; i < m.length; ++i) {
            b[i] = _blank(m[i], seed + 1_000 * i);
        }
    }

    function _structureOf(bytes32 pq, bytes32 inner) internal pure returns (bytes memory) {
        Member[] memory m = new Member[](2);
        (m[0], m[1]) = (Member(ML, pq, 1), Member(UAKinds.MSIG, inner, 1));
        return _msigKey(2, m);
    }

    /// The three `msig` writes with a placeholder in each member's place, then with the members' signatures: the control.
    /// forge-config: default.fuzz.runs = 16
    function testFuzz_placeholder_expectedRevert_msig(uint128 seed) public {
        (UARegistry r, bytes memory key, bytes32 inner) = _members();
        bytes memory d = _structureOf(UAKinds.uaOf(ML, key), inner);
        bytes32 ua = UAKinds.uaOf(UAKinds.MSIG, d);
        uint16 i = _indexOf(d, inner);
        IUARegistry.MemberSig[] memory sigs = _signedBy(d, key, i, UAKinds.PURPOSE_POP_V2, _regDigest(ua, UAKinds.MSIG));
        IUARegistry.MsigStructure memory st = UACall.structure(d);
        IUARegistry.MemberSig[] memory none = _blanks(sigs, seed);
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAPoP.selector));
        r.registerMsig(st, _none(), none, "");
        assertEq(r.registerMsig(st, _none(), sigs, ""), ua, "the control");
        _update(r, d, key, i, seed);
        _accept(r, inner, seed);
    }

    /// Both slots of `d` over `typed` under `purpose`: the ML-DSA-65 key's by the message of its hop, the inner's two EOAs'.
    function _signedBy(bytes memory d, bytes memory key, uint16 i, bytes32 purpose, bytes32 typed)
        internal
        pure
        returns (IUARegistry.MemberSig[] memory sigs)
    {
        bytes32 md = _memberDigest(UAKinds.uaOf(UAKinds.MSIG, d), purpose, typed);
        sigs = new IUARegistry.MemberSig[](2);
        sigs[i] = _innerSlot(i, typed);
        (sigs[1 - i].index, sigs[1 - i].sig) = (1 - i, _sig(key, UAKinds.uaMessage(ML, UAKinds.PURPOSE_MEMBER, md)));
    }

    function _update(UARegistry r, bytes memory d, bytes memory key, uint16 i, uint256 seed) internal {
        bytes32 ua = UAKinds.uaOf(UAKinds.MSIG, d);
        IUARegistry.MsigStructure memory st = UACall.structure(d);
        uint64 until = uint64(block.number + 9);
        bytes32 typed = UAKinds.msigUpdateDigest(ua, chainUidA, address(r), 1, st, 3, until);
        IUARegistry.MemberSig[] memory sigs = _signedBy(d, key, i, UAKinds.PURPOSE_MSIG_UPDATE, typed);
        IUARegistry.MemberSig[] memory none = _blanks(sigs, seed);
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
        r.updateMsig(ua, 1, st, 3, until, none, chainUidA);
        r.updateMsig(ua, 1, st, 3, until, sigs, chainUidA);
        (uint64 v,,) = r.msigStateOf(ua);
        assertEq(v, 1, "the control");
    }

    /// An `msig` slot's acceptance and an EOA's, in an `msig` registered without a PoP.
    function _accept(UARegistry r, bytes32 inner, uint256 seed) internal {
        Member[] memory m = new Member[](2);
        (m[0], m[1]) = (Member(1, _pad(vm.addr(KEY)), 1), Member(UAKinds.MSIG, inner, 1));
        bytes memory d = _msigKey(2, m);
        bytes32 ua = r.registerMsig(UACall.structure(d), _none(), new IUARegistry.MemberSig[](0), "");
        IUARegistry.MemberSig[2] memory s =
            [_innerSlot(_indexOf(d, inner), UAKinds.membershipDigest(ua, inner)), _acceptEoaSig(d, KEY)];
        for (uint256 k; k < 2; ++k) {
            IUARegistry.MemberSig memory none = _blank(s[k], seed);
            vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
            r.acceptMembership(ua, none);
            r.acceptMembership(ua, s[k]);
        }
        (,, uint256 accepted) = r.msigStateOf(ua);
        assertEq(accepted, 3, "the control");
    }

    /// forge-config: default.fuzz.runs = 8
    function testFuzz_placeholder_expectedRevert_classical(uint128 seed) public {
        uint256 rows;
        for (; vm.keyExistsJson(sj, string.concat(".derived[", vm.toString(rows), "]")); ++rows) {
            _row(sj, string.concat(".derived[", vm.toString(rows), "]."), seed);
        }
        assertEq(rows, 10, "kinds");
    }

    /// forge-config: default.fuzz.runs = 4
    function testFuzz_placeholder_expectedRevert_pq(uint128 seed) public {
        uint256 rows;
        for (; vm.keyExistsJson(pj, string.concat(".kinds[", vm.toString(rows), "]")); ++rows) {
            _row(pj, string.concat(".kinds[", vm.toString(rows), "]."), seed);
        }
        assertEq(rows, 6, "kinds");
    }

    function _p256(bytes32 m) internal pure returns (bytes memory) {
        (bytes32 r, bytes32 s) = vm.signP256(KEY, sha256(abi.encodePacked(m)));
        if (uint256(s) > ORDER / 2) s = bytes32(ORDER - uint256(s));
        return abi.encodePacked(r, s);
    }

    /// `setPaymentKemKey` with the UA's own signature is stored: the control of its refusal; a generation that does not hold the
    /// UA refuses the signed write with the same `UAUnauthorized(ua)`, so that revert says nothing there.
    function test_signedPaymentKem_stored_atTheHolderAlone() public {
        (uint256 x, uint256 y) = vm.publicKeyP256(KEY);
        bytes memory k = abi.encodePacked(x, y);
        uint16 kind = UAKinds.P256;
        bytes32 ua = UAKinds.uaOf(kind, k);
        IUARegistry.KemKey memory kem = _kem(7);
        IUARegistry.UASig memory s;
        s.signature = _p256(
            UAKinds.uaMessage(
                kind, UAKinds.PURPOSE_PAYMENT_KEM, UAKinds.paymentKemRecordDigest(ua, 1, 1, UACall.kemPk(kem))
            )
        );
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
        reg.setPaymentKemKey(ua, 1, 1, kem, s); // held nowhere yet
        bytes32 d = reg.registrationDigest(ua, kind, 0, reg.kemRecordHash(ua, 0, UACall.kem("")), 0);
        UACall.register(reg, kind, k, _none(), _p256(UAKinds.uaMessage(kind, UAKinds.PURPOSE_POP_V2, d)), "");
        // a later generation of the line whose predecessor holds the UA refuses the signed write; the holder takes it
        UARegistry.KindConfig[] memory none;
        UARegistry next =
            _deploy(address(uint160(REG_A) + 1), chainUidA, address(reg), false, BUDGET, address(0), true, none);
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
        next.setPaymentKemKey(ua, 1, 1, kem, s);
        assertEq(reg.paymentKemCount(ua, 1), 0);
        reg.setPaymentKemKey(ua, 1, 1, kem, s);
        assertEq(reg.paymentKemCount(ua, 1), 1);
    }
}
