// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {UARegistry} from "../../src/ua/UARegistry.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {ZetherSchnorrBls12381Verifier} from "../../src/ua/verifiers/PairingVerifiers.sol";
import {ZetherKeys} from "../zether/helpers/ZetherKeys.sol";
import {UARegistryBase} from "./UARegistryBase.sol";
import {UACall} from "./UACall.sol";

/// A PQ verifier that accepts every signature: an `msig` of ML-DSA-65 members whose stored signature is real-sized.
contract PayAcceptAll {
    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bool) {
        return true;
    }

    function verifyPop(bytes calldata, bytes32, bytes calldata) external pure returns (bool) {
        return true;
    }
}

/// ZAP-0054 / PQP-0080 (plan 2026-12-05-pqz-anonymity-l2 Task 25a): the payment KEM record, `setPaymentKemKey` and its views,
/// families 1 (zether-pool) and 2 (pqz-pool). The stand-in verifier for the classical and ML-DSA-65 kinds, the real Zether
/// Schnorr verifier for 0x0141.
contract PaymentKemTest is UARegistryBase {
    uint16 internal constant ML = UAKinds.MLDSA65;
    uint16 internal constant ZK = UAKinds.ZETHER_BLS12381;
    uint16 internal constant P256 = UAKinds.P256;
    uint256 internal constant XZ = 0xA11CE5;
    uint256 internal constant ALICE = 0xA11CE;
    uint256 internal constant BOB = 0xB0B;
    address internal constant REG_P = 0x5cA0000000000000000000000000000000000011;
    address internal constant REG_BIG = 0x5CA0000000000000000000000000000000000012;

    UARegistry internal r;
    bytes internal ml1;
    bytes32 internal pq; // ML-DSA-65 holder of `ml1`

    function setUp() public override {
        super.setUp();
        r = _deploy(REG_P, chainUidA, address(0), false, BUDGET, address(0), true, _pcfgs(address(mock)));
        ml1 = _ml(1);
        pq = _register(r, ML, ml1);
    }

    function _pcfgs(address v) internal returns (UARegistry.KindConfig[] memory c) {
        UARegistry.KindConfig[] memory base = _cfgs(v);
        c = new UARegistry.KindConfig[](base.length + 2);
        for (uint256 i; i < base.length; ++i) {
            c[i] = base[i];
        }
        c[base.length] = UARegistry.KindConfig(ML, v, 400_000, false, 0);
        c[base.length + 1] = UARegistry.KindConfig(ZK, address(new ZetherSchnorrBls12381Verifier()), 70_000, false, 0);
    }

    function _ml(uint256 salt) internal pure returns (bytes memory pk) {
        pk = new bytes(1952);
        for (uint256 i; i < pk.length; i += 32) {
            bytes32 w = keccak256(abi.encode(salt, i));
            for (uint256 j; j < 32 && i + j < pk.length; ++j) {
                pk[i + j] = w[j];
            }
        }
    }

    function _kemPk(uint256 seed) internal pure returns (bytes memory pk) {
        pk = new bytes(UAKinds.KEM_PK_LENGTH);
        for (uint256 i; i < pk.length; ++i) {
            pk[i] = bytes1(uint8(uint256(keccak256(abi.encode(seed, i)))));
        }
        pk[0] = bytes1(UAKinds.KEM_SCHEME_MLKEM1024_X25519);
    }

    function _md(bytes32 ua, uint8 f, uint64 v, bytes memory pk) internal pure returns (bytes32) {
        return UAKinds.paymentKemRecordDigest(ua, f, v, pk);
    }

    /// The stand-in signature of `key` (kind `kind`) over the record `(ua, f, v, pk)` under `purpose`.
    function _psig(uint16 kind, bytes memory key, bytes32 purpose, bytes32 digest)
        internal
        pure
        returns (IUARegistry.UASig memory s)
    {
        s.signature = _sig(key, UAKinds.uaMessage(kind, purpose, digest));
    }

    function _pay(bytes32 ua, uint8 f, uint64 v, bytes memory pk) internal {
        _send(ua, f, v, pk, _psig(ML, ml1, UAKinds.PURPOSE_PAYMENT_KEM, _md(ua, f, v, pk)));
    }

    function _send(bytes32 ua, uint8 f, uint64 v, bytes memory pk, IUARegistry.UASig memory s) internal {
        r.setPaymentKemKey(ua, f, v, UACall.kem(pk), s);
    }

    function _at(UARegistry x, bytes32 ua, uint8 f, uint64 v)
        internal
        view
        returns (bytes memory pk, bytes memory sig)
    {
        (IUARegistry.KemKey memory k, bytes32 h, bytes memory s) = x.paymentKemAt(ua, f, v);
        pk = UAKinds.kemPk(k);
        assertEq(h, pk.length == 0 ? bytes32(0) : keccak256(pk), "kemPkHash");
        sig = s;
    }

    function _zregister() internal returns (bytes32 ua, bytes memory y) {
        y = ZetherKeys.pub(XZ, true);
        ua = UAKinds.uaOf(ZK, y);
        bytes memory pop = ZetherKeys.schnorr(
            XZ,
            r.uaMessage(
                ZK, UAKinds.PURPOSE_POP_V2, UAKinds.registrationDigest(ua, ZK, 0, UAKinds.kemRecordHash(ua, 0, ""), 0)
            ),
            true
        );
        UACall.register(r, ZK, y, _none(), pop, "");
    }

    // ----- typed record -----

    function test_UAPaymentKemRecordTypehashIsPinned() public pure {
        // review D-5: the write's selector as a literal (the node pins the same, `ua_portable_registry_writes_are_call_jobs`)
        assertEq(IUARegistry.setPaymentKemKey.selector, bytes4(0x3cbc8a46));
        assertEq(
            UAKinds.UA_PAYMENT_KEM_RECORD_TYPEHASH,
            keccak256("UAPaymentKemRecord(bytes32 ua,uint8 family,uint64 version,uint8 scheme,bytes32 kemPkHash)")
        );
        assertEq(
            UAKinds.UA_PAYMENT_KEM_RECORD_TYPEHASH, 0xaf6cb87ab1ebdedb4e071b85d8ec42a79ca90ae5f7d29214015501f4d2ad8cd0
        );
        assertEq(UAKinds.PURPOSE_PAYMENT_KEM, keccak256("scaas.ua.purpose.payment-kem.v1"));
        assertEq(UAKinds.PURPOSE_PAYMENT_KEM, 0xece44926d9a8b269d7430be046795ebe64debcd95b1b868908d699ff94d50861);
        bytes memory pk = _kemPk(1);
        bytes32 ua = bytes32(uint256(0xbeef));
        assertEq(
            UAKinds.paymentKemRecordDigest(ua, 2, 7, pk),
            UAKinds.portableDigest(
                keccak256(
                    abi.encode(UAKinds.UA_PAYMENT_KEM_RECORD_TYPEHASH, ua, uint8(2), uint64(7), uint8(1), keccak256(pk))
                )
            )
        );
    }

    // ----- the write entry -----

    /// ZAP-0054's checks in order, each against a record that fails every later one too.
    function test_writeChecks_inOrder() public {
        bytes memory pk = _kemPk(1);
        bytes32 other = UAKinds.uaOf(ML, _ml(2)); // registered nowhere
        IUARegistry.KemKey memory bad = IUARegistry.KemKey(2, new bytes(1567), bytes32(0));
        IUARegistry.UASig memory none;
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, other));
        r.setPaymentKemKey(other, 0, 1, bad, none);
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.PaymentKemFamily.selector, uint8(0)));
        r.setPaymentKemKey(pq, 0, 1, bad, none);
        _pay(pq, 2, 1, pk);
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAKemVersion.selector, pq, uint64(1)));
        r.setPaymentKemKey(pq, 2, 1, bad, none);
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAKemScheme.selector, uint8(2)));
        r.setPaymentKemKey(pq, 2, 2, bad, none);
        bad.scheme = 1;
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAKemKeyLength.selector, uint256(1600)));
        r.setPaymentKemKey(pq, 2, 2, bad, none);
        bytes memory pk2 = _kemPk(2);
        IUARegistry.KemKey memory k2 = UACall.kem(pk2);
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, pq));
        r.setPaymentKemKey(pq, 2, 2, k2, none);
        // the chat KEM record's purpose and record, the other family's record: each refused
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, pq));
        r.setPaymentKemKey(pq, 2, 2, k2, _psig(ML, ml1, UAKinds.PURPOSE_KEM, _md(pq, 2, 2, pk2)));
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, pq));
        r.setPaymentKemKey(pq, 2, 2, k2, _psig(ML, ml1, UAKinds.PURPOSE_KEM, UAKinds.kemRecordDigest(pq, 2, pk2)));
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, pq));
        r.setPaymentKemKey(pq, 2, 2, k2, _psig(ML, ml1, UAKinds.PURPOSE_PAYMENT_KEM, _md(pq, 1, 2, pk2)));
        _pay(pq, 2, 2, pk2);
        assertEq(r.paymentKemCount(pq, 2), 2);
    }

    function test_family1_and_family2_accepted() public {
        for (uint8 f = 1; f <= 2; ++f) {
            bytes memory pk = _kemPk(f);
            IUARegistry.UASig memory s = _psig(ML, ml1, UAKinds.PURPOSE_PAYMENT_KEM, _md(pq, f, 1, pk));
            vm.expectEmit(true, true, true, true, address(r));
            emit IUARegistry.UAPaymentKemSet(pq, f, 1, keccak256(pk));
            r.setPaymentKemKey(pq, f, 1, UACall.kem(pk), s);
            (bytes memory got, bytes memory sig) = _at(r, pq, f, 1);
            assertEq(got, pk, "the key");
            assertEq(sig, s.signature, "the signature, kept after the key");
            assertEq(r.paymentKemCount(pq, f), 1);
            assertEq(r.paymentKemLatest(pq, f), 1);
        }
    }

    function test_family0_and_unlisted_refused() public {
        bytes memory pk = _kemPk(1);
        uint8[5] memory fs = [uint8(0), 3, 4, 7, 255];
        for (uint256 i; i < fs.length; ++i) {
            IUARegistry.UASig memory s = _psig(ML, ml1, UAKinds.PURPOSE_PAYMENT_KEM, _md(pq, fs[i], 1, pk));
            vm.expectRevert(abi.encodeWithSelector(IUARegistry.PaymentKemFamily.selector, fs[i]));
            r.setPaymentKemKey(pq, fs[i], 1, UACall.kem(pk), s);
        }
    }

    function test_scheme1_key1601Bytes() public {
        IUARegistry.UASig memory none;
        uint8[3] memory schemes = [uint8(0), 2, 255];
        for (uint256 i; i < schemes.length; ++i) {
            vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAKemScheme.selector, schemes[i]));
            r.setPaymentKemKey(pq, 2, 1, IUARegistry.KemKey(schemes[i], new bytes(1568), bytes32(0)), none);
        }
        uint256[3] memory ek = [uint256(0), 1567, 1569];
        for (uint256 i; i < ek.length; ++i) {
            vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAKemKeyLength.selector, 33 + ek[i]));
            r.setPaymentKemKey(pq, 2, 1, IUARegistry.KemKey(1, new bytes(ek[i]), bytes32(0)), none);
        }
        _pay(pq, 2, 1, _kemPk(1));
    }

    /// A Zether UA (its Schnorr) and a classical single key publish: the `UAKemHolder` lift is this record's only.
    function test_zetherUA_andNonPqKind_publish() public {
        (bytes32 zua,) = _zregister();
        bytes memory pk = _kemPk(1);
        IUARegistry.UASig memory zs;
        zs.signature = ZetherKeys.schnorr(XZ, r.uaMessage(ZK, UAKinds.PURPOSE_PAYMENT_KEM, _md(zua, 1, 1, pk)), true);
        r.setPaymentKemKey(zua, 1, 1, UACall.kem(pk), zs);
        (bytes memory got,) = _at(r, zua, 1, 1);
        assertEq(got, pk);
        _classicalPublishes(pk);
        // a Zether signature under the wrong record is refused (the real verifier, not a stand-in)
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, zua));
        r.setPaymentKemKey(zua, 1, 2, UACall.kem(pk), zs);
    }

    function _classicalPublishes(bytes memory pk) internal {
        bytes memory p = _key(P256);
        bytes32 cua = _register(r, P256, p);
        IUARegistry.UASig memory s = _psig(P256, p, UAKinds.PURPOSE_PAYMENT_KEM, _md(cua, 2, 4, pk));
        _send(cua, 2, 4, pk, s);
        (bytes memory got,) = _at(r, cua, 2, 4);
        assertEq(got, pk);
    }

    function test_setKemKey_stillRefusesThem() public {
        (bytes32 zua,) = _zregister();
        bytes32 cua = _register(r, P256, _key(P256));
        IUARegistry.UASig memory none;
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAKemHolder.selector, zua));
        r.setKemKey(zua, 1, UACall.kem(_kemPk(1)), none);
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAKemHolder.selector, cua));
        r.setKemKey(cua, 1, UACall.kem(_kemPk(1)), none);
    }

    function test_versions_outOfOrder_sparse_writeOnce() public {
        uint64[4] memory vs = [uint64(7), 2, 1000, 0];
        for (uint256 i; i < vs.length; ++i) {
            _pay(pq, 2, vs[i], _kemPk(10 + i));
        }
        assertEq(r.paymentKemCount(pq, 2), 4);
        uint64[] memory got = r.paymentKemVersions(pq, 2, 0, 100);
        assertEq(got.length, 4);
        for (uint256 i; i < vs.length; ++i) {
            assertEq(got[i], vs[i], "publication order");
        }
        got = r.paymentKemVersions(pq, 2, 1, 2);
        assertEq(got.length, 2);
        assertEq(got[0], 2);
        assertEq(got[1], 1000);
        assertEq(r.paymentKemVersions(pq, 2, 3, 100).length, 1, "cut at the end");
        assertEq(r.paymentKemVersions(pq, 2, 9, 100).length, 0, "past the end");
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.PageTooLarge.selector, uint256(101)));
        r.paymentKemVersions(pq, 2, 0, 101);
        (bytes memory none,) = _at(r, pq, 2, 3);
        assertEq(none.length, 0, "a version not stored");
        // write-once: a used version, another key and a good signature
        for (uint256 i; i < vs.length; ++i) {
            bytes memory pk = _kemPk(99);
            IUARegistry.UASig memory s = _psig(ML, ml1, UAKinds.PURPOSE_PAYMENT_KEM, _md(pq, 2, vs[i], pk));
            vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAKemVersion.selector, pq, vs[i]));
            r.setPaymentKemKey(pq, 2, vs[i], UACall.kem(pk), s);
            (bytes memory kept,) = _at(r, pq, 2, vs[i]);
            assertEq(kept, _kemPk(10 + i), "the first key kept");
        }
    }

    /// A PQ-eligible `msig` of thirteen ML-DSA-65 members (3,309-byte signatures): its record's signature, over 40 KB, stored
    /// by `writeChunks` and read back whole.
    function test_msigSignature_40KB_storedAndReadWhole() public {
        UARegistry.KindConfig[] memory c = _cfgs(address(mock));
        UARegistry.KindConfig[] memory k = new UARegistry.KindConfig[](c.length + 1);
        for (uint256 i; i < c.length; ++i) {
            k[i] = c[i];
        }
        k[c.length] = UARegistry.KindConfig(ML, address(new PayAcceptAll()), 400_000, false, 0);
        UARegistry big = _deploy(REG_BIG, chainUidA, address(0), false, BUDGET, address(0), true, k);
        uint256 n = 13;
        Member[] memory m = new Member[](n);
        for (uint256 i; i < n; ++i) {
            bytes memory key = _ml(100 + i);
            UACall.register(big, ML, key, _none(), hex"01", "");
            m[i] = Member(ML, UAKinds.uaOf(ML, key), 1);
        }
        bytes memory d = _msigKey(uint16(n), m);
        IUARegistry.MemberSig[] memory ms = new IUARegistry.MemberSig[](n);
        for (uint256 i; i < n; ++i) {
            bytes memory s = new bytes(3309);
            s[0] = bytes1(uint8(i + 1));
            s[3308] = 0xee;
            ms[i] = IUARegistry.MemberSig(uint16(i), new IUARegistry.InnerSig[](0), s);
        }
        bytes32 ua = UACall.register(big, UAKinds.MSIG, d, _none(), abi.encode(ms), "");
        IUARegistry.UASig memory sig;
        sig.members = ms;
        bytes memory pk = _kemPk(1);
        big.setPaymentKemKey(ua, 1, 1, UACall.kem(pk), sig);
        (bytes memory got, bytes memory stored) = _at(big, ua, 1, 1);
        assertEq(got, pk);
        assertGt(stored.length, 40_000, "over 40 KB");
        assertEq(stored, abi.encode(ms), "abi.encode(members), an empty tag (version 0)");
    }

    /// Review F-2 (ZAP-0054, CTR-UA-0075): once its members accepted their slots, a classical-dominant `msig` publishes a payment
    /// KEM key and then a request by the quorum of its current structure (`msigOk`, as `updateMsig`), whatever its PQ weight.
    /// The member's signature is message-sensitive (ECDSA over the record's digest): over another version, or its
    /// acceptance signature reused, `UAUnauthorized`.
    function test_classicalMsig_acceptedQuorum_publishes() public {
        Member[] memory m = new Member[](2);
        m[0] = Member(UAKinds.EVM_EOA, _pad(vm.addr(ALICE)), 1);
        m[1] = Member(UAKinds.EVM_EOA, _pad(vm.addr(BOB)), 1);
        bytes memory d = _msigKey(1, m);
        bytes32 ua = UACall.register(r, UAKinds.MSIG, d, _none(), "", "");
        IUARegistry.MemberSig memory acc = _acceptEoaSig(d, ALICE);
        r.acceptMembership(ua, acc);
        r.acceptMembership(ua, _acceptEoaSig(d, BOB));
        bytes memory pk = _kemPk(1);
        uint16 a = _indexOf(d, _pad(vm.addr(ALICE)));
        IUARegistry.UASig memory s;
        s.members = new IUARegistry.MemberSig[](1);
        s.members[0] = IUARegistry.MemberSig(a, new IUARegistry.InnerSig[](0), _ecdsa(ALICE, _md(ua, 1, 2, pk)));
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
        r.setPaymentKemKey(ua, 1, 1, UACall.kem(pk), s);
        s.members[0] = acc;
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
        r.setPaymentKemKey(ua, 1, 1, UACall.kem(pk), s);
        s.members[0] = IUARegistry.MemberSig(a, new IUARegistry.InnerSig[](0), _ecdsa(ALICE, _md(ua, 1, 1, pk)));
        // the quorum's signature with a version tag the stored msig (version 0) does not carry, then with keyData set
        s.signature = abi.encodePacked(uint64(1));
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
        r.setPaymentKemKey(ua, 1, 1, UACall.kem(pk), s);
        (s.signature, s.keyData) = ("", d);
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
        r.setPaymentKemKey(ua, 1, 1, UACall.kem(pk), s);
        s.keyData = "";
        r.setPaymentKemKey(ua, 1, 1, UACall.kem(pk), s);
        assertEq(r.paymentKemCount(ua, 1), 1);
        bytes memory aK = new bytes(32);
        aK[0] = 0x07;
        address token = address(0x70cE);
        bytes32 qd = UAKinds.paymentRequestDigest(ua, 1, chainUidA, token, 0, 1, 0, 5, aK);
        s.members[0] = IUARegistry.MemberSig(a, new IUARegistry.InnerSig[](0), _ecdsa(ALICE, qd));
        r.setPaymentRequest(ua, 1, chainUidA, token, 0, 1, 0, 5, aK, s);
        assertEq(r.paymentRequestCount(ua, 1, token), 1);
    }

    /// Review A-1 + E-2: a PQ-eligible `msig` of two ML-DSA-65 members under the message-sensitive stand-in verifier, per
    /// payment writer (a registration's entry, `setPaymentKemKey`, `setPaymentRequest`): the PoP's member signatures reused
    /// and a signature over another field are `UAUnauthorized`; the members' signatures over the record's `memberDigest`
    /// under `PURPOSE_PAYMENT_KEM` land.
    function test_msigMember_messageSensitive() public {
        Member[] memory m = new Member[](2);
        bytes[] memory keys = new bytes[](2);
        for (uint256 i; i < 2; ++i) {
            keys[i] = _ml(60 + i);
            _register(r, ML, keys[i]);
            m[i] = Member(ML, UAKinds.uaOf(ML, keys[i]), 1);
        }
        bytes memory d = _msigKey(2, m);
        bytes32 ua = UAKinds.uaOf(UAKinds.MSIG, d);
        IUARegistry.MemberSig[] memory pop = _mlSigs(d, keys, UAKinds.PURPOSE_POP_V2, _regDigest(ua, UAKinds.MSIG));
        bytes memory pk = _kemPk(7);
        // a registration's entry (RegLib `_entry`)
        IUARegistry.UAAttrs memory a;
        a.paymentKems = new IUARegistry.UAPaymentKemAttr[](1);
        (a.paymentKems[0].family, a.paymentKems[0].version, a.paymentKems[0].kem) = (1, 1, UACall.kem(pk));
        a.paymentKems[0].sig.members = pop;
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
        UACall.register(r, UAKinds.MSIG, d, a, abi.encode(pop), "");
        a.paymentKems[0].sig.members = _mlSigs(d, keys, UAKinds.PURPOSE_PAYMENT_KEM, _md(ua, 1, 2, pk));
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
        UACall.register(r, UAKinds.MSIG, d, a, abi.encode(pop), "");
        a.paymentKems[0].sig.members = _mlSigs(d, keys, UAKinds.PURPOSE_PAYMENT_KEM, _md(ua, 1, 1, pk));
        assertEq(UACall.register(r, UAKinds.MSIG, d, a, abi.encode(pop), ""), ua);
        assertEq(r.paymentKemCount(ua, 1), 1);
        // setPaymentKemKey
        IUARegistry.UASig memory s;
        s.members = pop;
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
        r.setPaymentKemKey(ua, 1, 2, UACall.kem(pk), s);
        s.members = _mlSigs(d, keys, UAKinds.PURPOSE_PAYMENT_KEM, _md(ua, 1, 3, pk));
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
        r.setPaymentKemKey(ua, 1, 2, UACall.kem(pk), s);
        s.members = _mlSigs(d, keys, UAKinds.PURPOSE_PAYMENT_KEM, _md(ua, 1, 2, pk));
        r.setPaymentKemKey(ua, 1, 2, UACall.kem(pk), s);
        assertEq(r.paymentKemCount(ua, 1), 2);
        // setPaymentRequest: the key record's signature reused, another k, then the request's own
        bytes memory aK = new bytes(32);
        aK[31] = 0x09;
        address token = address(0x70cE);
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
        r.setPaymentRequest(ua, 1, chainUidA, token, 0, 2, 0, 5, aK, s);
        s.members = _mlSigs(
            d, keys, UAKinds.PURPOSE_PAYMENT_KEM, UAKinds.paymentRequestDigest(ua, 1, chainUidA, token, 0, 2, 0, 6, aK)
        );
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
        r.setPaymentRequest(ua, 1, chainUidA, token, 0, 2, 0, 5, aK, s);
        s.members = _mlSigs(
            d, keys, UAKinds.PURPOSE_PAYMENT_KEM, UAKinds.paymentRequestDigest(ua, 1, chainUidA, token, 0, 2, 0, 5, aK)
        );
        r.setPaymentRequest(ua, 1, chainUidA, token, 0, 2, 0, 5, aK, s);
        assertEq(r.paymentRequestCount(ua, 1, token), 1);
    }

    /// Each ML-DSA-65 member of `d` (slot order = `keys` order) signs `digest` under `purpose` as a derived member does:
    /// `uaMessage(ML, PURPOSE_MEMBER, memberDigest(ua, uaMessage(MSIG, purpose, digest)))` (the stand-in signature).
    function _mlSigs(bytes memory d, bytes[] memory keys, bytes32 purpose, bytes32 digest)
        internal
        pure
        returns (IUARegistry.MemberSig[] memory ms)
    {
        bytes32 ua = UAKinds.uaOf(UAKinds.MSIG, d);
        bytes32 md = _memberDigest(ua, purpose, digest);
        ms = new IUARegistry.MemberSig[](keys.length);
        for (uint256 i; i < keys.length; ++i) {
            ms[i] = IUARegistry.MemberSig(
                _indexOf(d, UAKinds.uaOf(ML, keys[i])),
                new IUARegistry.InnerSig[](0),
                _sig(keys[i], UAKinds.uaMessage(ML, UAKinds.PURPOSE_MEMBER, md))
            );
        }
        if (ms[0].index > ms[1].index) (ms[0], ms[1]) = (ms[1], ms[0]);
    }

    /// A classical-dominant `msig` before its members accepted their slots (an empty `pop` at registration): its empty
    /// `members` and an EOA's signature are both refused (controller call 87; review F-2's refusal control).
    function test_classicalMsig_refused() public {
        Member[] memory m = new Member[](2);
        m[0] = Member(UAKinds.EVM_EOA, _pad(vm.addr(ALICE)), 1);
        m[1] = Member(UAKinds.EVM_EOA, _pad(vm.addr(BOB)), 1);
        bytes memory d = _msigKey(1, m);
        bytes32 ua = UACall.register(r, UAKinds.MSIG, d, _none(), "", "");
        bytes memory pk = _kemPk(1);
        IUARegistry.UASig memory s;
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
        r.setPaymentKemKey(ua, 1, 1, UACall.kem(pk), s);
        s.members = new IUARegistry.MemberSig[](1);
        s.members[0] = IUARegistry.MemberSig(
            _indexOf(d, _pad(vm.addr(ALICE))), new IUARegistry.InnerSig[](0), _ecdsa(ALICE, _md(ua, 1, 1, pk))
        );
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
        r.setPaymentKemKey(ua, 1, 1, UACall.kem(pk), s);
        assertEq(r.paymentKemCount(ua, 1), 0);
    }

    function test_latest_isLastPublished_notHighest() public {
        assertEq(r.paymentKemLatest(pq, 2), 0, "none");
        _pay(pq, 2, 9, _kemPk(1));
        _pay(pq, 2, 3, _kemPk(2));
        assertEq(r.paymentKemLatest(pq, 2), 3, "the last published");
        _pay(pq, 2, 5, _kemPk(3));
        assertEq(r.paymentKemLatest(pq, 2), 5);
        assertEq(r.paymentKemLatest(pq, 1), 0, "the other family");
    }

    function test_families_bitMask() public {
        assertEq(r.paymentKemFamilies(), 6, "bits 1 and 2");
        bytes memory pk = _kemPk(1);
        for (uint256 f; f < 256; ++f) {
            IUARegistry.UASig memory s = _psig(ML, ml1, UAKinds.PURPOSE_PAYMENT_KEM, _md(pq, uint8(f), 1, pk));
            if ((r.paymentKemFamilies() >> f) & 1 == 0) {
                vm.expectRevert(abi.encodeWithSelector(IUARegistry.PaymentKemFamily.selector, uint8(f)));
            }
            r.setPaymentKemKey(pq, uint8(f), 1, UACall.kem(pk), s);
        }
        assertEq(r.paymentKemCount(pq, 1) + r.paymentKemCount(pq, 2), 2);
    }

    /// The chat KEM record space (CTR-UA-0032) is another one: a payment record leaves it empty, its own write still takes
    /// version 1, and neither record's signature passes as the other's.
    function test_chatKemSpace_untouched() public {
        bytes memory pk = _kemPk(1);
        _pay(pq, 2, 1, pk);
        (IUARegistry.KemKey memory chat,) = r.kemKeyAt(pq, 1);
        assertEq(chat.scheme, 0, "no chat record");
        (uint64 v,,) = r.kemKeyOf(pq);
        assertEq(v, 0);
        (,, uint8 kemChecked) = r.checkedOf(pq);
        assertEq(kemChecked, UAKinds.CHECKED_NONE);
        bytes memory ck = _kemPk(2);
        IUARegistry.UASig memory paySig = _psig(ML, ml1, UAKinds.PURPOSE_PAYMENT_KEM, _md(pq, 2, 1, ck));
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, pq));
        r.setKemKey(pq, 1, UACall.kem(ck), paySig);
        r.setKemKey(pq, 1, UACall.kem(ck), _psig(ML, ml1, UAKinds.PURPOSE_KEM, UAKinds.kemRecordDigest(pq, 1, ck)));
        (chat,) = r.kemKeyAt(pq, 1);
        assertEq(UAKinds.kemPk(chat), ck);
        (bytes memory got,) = _at(r, pq, 2, 1);
        assertEq(got, pk, "the payment record unmoved");
        assertEq(r.paymentKemCount(pq, 2), 1);
    }

    function test_perFamilyVersions_independent() public {
        (bytes memory a, bytes memory b) = (_kemPk(1), _kemPk(2));
        _pay(pq, 1, 5, a);
        _pay(pq, 2, 5, b);
        (bytes memory g1,) = _at(r, pq, 1, 5);
        (bytes memory g2,) = _at(r, pq, 2, 5);
        assertEq(g1, a);
        assertEq(g2, b);
        assertEq(r.paymentKemCount(pq, 1), 1);
        assertEq(r.paymentKemCount(pq, 2), 1);
        _pay(pq, 2, 6, a);
        (g1,) = _at(r, pq, 1, 6);
        assertEq(g1.length, 0, "family 1 has no version 6");
        assertEq(r.paymentKemLatest(pq, 1), 5);
        assertEq(r.paymentKemLatest(pq, 2), 6);
    }

    /// A UA held by an older generation has no payment record space in this one; a UA registered nowhere neither.
    function test_unregistered_refused() public {
        bytes memory pk = _kemPk(1);
        bytes32 ua = UAKinds.uaOf(ML, _ml(7));
        IUARegistry.UASig memory s = _psig(ML, _ml(7), UAKinds.PURPOSE_PAYMENT_KEM, _md(ua, 2, 1, pk));
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
        r.setPaymentKemKey(ua, 2, 1, UACall.kem(pk), s);
    }
}
