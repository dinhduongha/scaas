// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {SSTORE2} from "../../src/common/SSTORE2.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {UARegistry} from "../../src/ua/UARegistry.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {Secp256k1Verifier} from "../../src/ua/verifiers/Secp256k1Verifier.sol";
import {UARegistryBase} from "./UARegistryBase.sol";
import {UACall} from "./UACall.sol";
import {PayAcceptAll} from "./PaymentKem.t.sol";
import {BlsMultiBls12381Verifier} from "../../src/ua/verifiers/BlsMultiBls12381Verifier.sol";
import {BlsMultiKit} from "./BlsMultiKit.sol";

/// ZAP-0054 / PQP-0080 (plan 2026-12-05-pqz-anonymity-l2 Task 25b): published payment requests, `setPaymentRequest` and its
/// views, families 1 and 2; the typed record against `smartcontracts/vectors/ua/payment_request.json` (clientkeys' rows).
/// A secp256k1 (0x0108) holder on its real verifier, its key `keccak256(label) mod n` (the vector's). Task 25d (ZAP-0054
/// `request-kem-hash`, owner 2026-12-13): the record's optional `kemPkHash`, zero or the hash stored for the version.
contract PaymentRequestTest is UARegistryBase {
    uint16 internal constant SECP = UAKinds.SECP256K1;
    uint16 internal constant ML87 = UAKinds.MLDSA87;
    uint256 internal constant N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    address internal constant REG_R = 0x5CA0000000000000000000000000000000000013;
    address internal constant REG_BIG = 0x5CA0000000000000000000000000000000000014;
    address internal constant REG_C1 = 0x5CA0000000000000000000000000000000000019;
    address internal constant REG_BLS = 0x5ca000000000000000000000000000000000001a;
    address internal constant TOKEN = address(0x70cE);

    UARegistry internal r;
    uint256 internal sk;
    bytes32 internal ua;
    string internal vec;

    function setUp() public override {
        super.setUp();
        vec = vm.readFile("../vectors/ua/payment_request.json");
        sk = uint256(keccak256(bytes(vm.parseJsonString(vec, ".signer.label")))) % N;
        UARegistry.KindConfig[] memory c = new UARegistry.KindConfig[](1);
        c[0] = UARegistry.KindConfig(SECP, address(new Secp256k1Verifier()), 400_000, false, 0);
        r = _deploy(REG_R, chainUidA, address(0), false, BUDGET, address(0), true, c);
        bytes memory key = _pub(sk);
        ua = UAKinds.uaOf(SECP, key);
        UACall.register(
            r, SECP, key, _none(), _sign(sk, UAKinds.uaMessage(SECP, UAKinds.PURPOSE_POP_V2, _regDigest(ua, SECP))), ""
        );
    }

    // ----- keys and signatures -----

    function _pub(uint256 k) internal returns (bytes memory) {
        Vm.Wallet memory w = vm.createWallet(k);
        return abi.encodePacked(w.publicKeyX, w.publicKeyY);
    }

    function _sign(uint256 k, bytes32 m) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r_, bytes32 s) = vm.sign(k, m);
        return abi.encodePacked(r_, s, v);
    }

    function _uaSig(bytes32 digest) internal view returns (IUARegistry.UASig memory s) {
        s.signature = _sign(sk, UAKinds.uaMessage(SECP, UAKinds.PURPOSE_PAYMENT_KEM, digest));
    }

    function _kemPk(uint256 seed) internal pure returns (bytes memory pk) {
        pk = new bytes(UAKinds.KEM_PK_LENGTH);
        for (uint256 i; i < pk.length; ++i) {
            pk[i] = bytes1(uint8(uint256(keccak256(abi.encode(seed, i)))));
        }
        pk[0] = bytes1(UAKinds.KEM_SCHEME_MLKEM1024_X25519);
    }

    /// Payment KEM version `v` of `(ua, f)`, signed by the holder.
    function _kem(uint8 f, uint64 v) internal {
        bytes memory pk = _kemPk(v);
        r.setPaymentKemKey(ua, f, v, UACall.kem(pk), _uaSig(UAKinds.paymentKemRecordDigest(ua, f, v, pk)));
    }

    struct Req {
        uint8 f;
        bytes32 chain;
        address token;
        uint32 seq;
        uint64 kemVersion;
        bytes32 kemPkHash;
        uint32 k;
        bytes aK;
    }

    function _digest(Req memory q) internal view returns (bytes32) {
        return _digestOf(ua, q);
    }

    function _digestOf(bytes32 u, Req memory q) internal pure returns (bytes32) {
        return UAKinds.paymentRequestDigest(u, q.f, q.chain, q.token, q.seq, q.kemVersion, q.kemPkHash, q.k, q.aK);
    }

    function _send(Req memory q, IUARegistry.UASig memory s) internal {
        _sendTo(r, ua, q, s);
    }

    function _sendTo(UARegistry x, bytes32 u, Req memory q, IUARegistry.UASig memory s) internal {
        x.setPaymentRequest(u, q.f, q.chain, q.token, q.seq, q.kemVersion, q.kemPkHash, q.k, q.aK, s);
    }

    function _req(uint8 f, uint32 seq) internal view returns (Req memory q) {
        q = Req(f, chainUidA, TOKEN, seq, 1, 0, 7, new bytes(f == 1 ? 32 : 64));
        q.aK[0] = 0xa1;
    }

    /// The hash the registry stores for `_kem(f, v)`'s key.
    function _kh(uint64 v) internal pure returns (bytes32) {
        return keccak256(_kemPk(v));
    }

    function _publish(Req memory q) internal {
        _send(q, _uaSig(_digest(q)));
    }

    // ----- pins -----

    /// Task 25d: `0x55904983` -> `0xd25ec809` (`kemPkHash` after `kemVersion`); the old value reproduced from the old signature.
    function test_setPaymentRequestSelectorIsPinned() public pure {
        assertEq(
            bytes4(
                keccak256(
                    "setPaymentRequest(bytes32,uint8,bytes32,address,uint32,uint64,uint32,bytes,(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[]))"
                )
            ),
            bytes4(0x55904983),
            "the old shape"
        );
        assertEq(UARegistry.setPaymentRequest.selector, bytes4(0xd25ec809));
        assertEq(
            UARegistry.setPaymentRequest.selector,
            bytes4(
                keccak256(
                    "setPaymentRequest(bytes32,uint8,bytes32,address,uint32,uint64,bytes32,uint32,bytes,(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[]))"
                )
            )
        );
    }

    function test_UAPaymentRequestRecordTypehashIsPinned() public view {
        // Task 25d: 0xa02d6f3b…e629 -> 0xb0a40e7b…2f8a; the old value reproduced from the old type string
        assertEq(
            keccak256(
                "UAPaymentRequestRecord(bytes32 ua,uint8 family,bytes32 chainUid,address token,uint32 seq,uint64 kemVersion,uint32 k,bytes aK)"
            ),
            0xa02d6f3b1d5c7d39fa8797c4ba23c510b170dac6df64637e9cb0aec11b03e629,
            "the old type"
        );
        string memory t = vm.parseJsonString(vec, ".type");
        assertEq(
            t,
            "UAPaymentRequestRecord(bytes32 ua,uint8 family,bytes32 chainUid,address token,uint32 seq,uint64 kemVersion,bytes32 kemPkHash,uint32 k,bytes aK)"
        );
        assertEq(UAKinds.UA_PAYMENT_REQUEST_RECORD_TYPEHASH, keccak256(bytes(t)));
        assertEq(
            UAKinds.UA_PAYMENT_REQUEST_RECORD_TYPEHASH,
            0xb0a40e7b288cdbf3f6ea996e441604a4d80979a33e50a4048297c0a058a02f8a
        );
        assertEq(vm.parseJsonBytes32(vec, ".typehash"), UAKinds.UA_PAYMENT_REQUEST_RECORD_TYPEHASH);
        assertEq(vm.parseJsonBytes32(vec, ".purpose"), UAKinds.PURPOSE_PAYMENT_KEM);
    }

    // ----- the write entry -----

    /// ZAP-0054's checks in order, each against a request that fails every later one too.
    function test_requestChecks_inOrder() public {
        _kem(1, 1);
        _publish(_req(1, 0));
        bytes32 bad = _kh(1) ^ bytes32(uint256(1));
        Req memory q = Req(0, bytes32(uint256(1)), address(0), 9, 2, bad, 7, new bytes(5));
        IUARegistry.UASig memory none;
        bytes32 other = UAKinds.uaOf(SECP, _pub(sk + 1));
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, other));
        _sendTo(r, other, q, none);
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.PaymentKemFamily.selector, uint8(0)));
        _send(q, none);
        q.f = 1;
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAPaymentRequestChain.selector, q.chain));
        _send(q, none);
        q.chain = chainUidA;
        vm.expectRevert(IUARegistry.UAPaymentRequestToken.selector);
        _send(q, none);
        q.token = TOKEN;
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAPaymentRequestVersion.selector, ua, uint64(2)));
        _send(q, none);
        q.kemVersion = 1;
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAPaymentRequestKey.selector, bad));
        _send(q, none);
        q.kemPkHash = _kh(1);
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAPaymentRequestLength.selector, uint256(5)));
        _send(q, none);
        q.aK = new bytes(32);
        // a stale `seq` (0, landed) and one ahead (9)
        q.seq = 0;
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAPaymentRequestSeq.selector, uint32(0)));
        _send(q, _uaSig(_digest(q)));
        q.seq = 9;
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAPaymentRequestSeq.selector, uint32(9)));
        _send(q, none);
        q.seq = 1;
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
        _send(q, none);
        // the KEM record's purpose with the request's digest is the request's purpose: a chat-purpose signature is refused
        IUARegistry.UASig memory chat;
        chat.signature = _sign(sk, UAKinds.uaMessage(SECP, UAKinds.PURPOSE_KEM, _digest(q)));
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
        _send(q, chat);
        // a request for another chain word, signed, is refused at the chain check
        Req memory x = _req(1, 1);
        x.chain = bytes32(uint256(2));
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAPaymentRequestChain.selector, x.chain));
        _send(x, _uaSig(_digest(x)));
        _publish(q);
        assertEq(r.paymentRequestCount(ua, 1, TOKEN), 2);
    }

    function test_aK_32BytesFamily1_64BytesFamily2() public {
        _kem(1, 1);
        _kem(2, 1);
        uint256[5] memory bad = [uint256(0), 31, 33, 63, 65];
        for (uint8 f = 1; f <= 2; ++f) {
            for (uint256 i; i < bad.length + 1; ++i) {
                Req memory q = _req(f, 0);
                q.aK = new bytes(i < bad.length ? bad[i] : (f == 1 ? 64 : 32)); // and the other family's length
                vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAPaymentRequestLength.selector, q.aK.length));
                _send(q, _uaSig(_digest(q)));
            }
            _publish(_req(f, 0));
            (,,, bytes memory aK,) = r.paymentRequestLatest(ua, f, TOKEN);
            assertEq(aK.length, f == 1 ? 32 : 64);
            assertEq(aK, _req(f, 0).aK);
        }
    }

    function test_latest_atCountZero() public {
        (uint64 v, bytes32 h, uint32 k, bytes memory aK, bytes memory sig) = r.paymentRequestLatest(ua, 1, TOKEN);
        assertEq(v, 0);
        assertEq(h, 0);
        assertEq(k, 0);
        assertEq(aK.length, 0);
        assertEq(sig.length, 0);
        assertEq(r.paymentRequestCount(ua, 1, TOKEN), 0);
        assertEq(r.paymentRequests(ua, 1, TOKEN, 0, 100).length, 0);
    }

    /// The list per `(ua, family, token)` in publication order, each with its signature; pages, the bound, latest.
    function test_listAndViews() public {
        _kem(2, 1);
        _kem(2, 4);
        Req memory q = _req(2, 0);
        IUARegistry.UASig memory s0 = _uaSig(_digest(q));
        vm.expectEmit(true, true, true, true, address(r));
        emit IUARegistry.UAPaymentRequestSet(ua, 2, TOKEN, 0, 1, 7);
        _send(q, s0);
        q.seq = 1;
        q.kemVersion = 4;
        q.k = 8;
        _publish(q);
        assertEq(r.paymentRequestCount(ua, 2, TOKEN), 2);
        assertEq(r.paymentRequestCount(ua, 2, address(0xbeef)), 0, "another token");
        assertEq(r.paymentRequestCount(ua, 1, TOKEN), 0, "another family");
        IUARegistry.PaymentRequest[] memory l = r.paymentRequests(ua, 2, TOKEN, 0, 100);
        assertEq(l.length, 2);
        assertEq(l[0].kemVersion, 1);
        assertEq(l[0].k, 7);
        assertEq(l[0].sig, s0.signature);
        assertEq(l[1].kemVersion, 4);
        assertEq(l[1].k, 8);
        assertEq(r.paymentRequests(ua, 2, TOKEN, 1, 5).length, 1);
        assertEq(r.paymentRequests(ua, 2, TOKEN, 2, 5).length, 0);
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.PageTooLarge.selector, uint256(101)));
        r.paymentRequests(ua, 2, TOKEN, 0, 101);
        (uint64 v,, uint32 k,,) = r.paymentRequestLatest(ua, 2, TOKEN);
        assertEq(v, 4);
        assertEq(k, 8);
    }

    // ----- kemPkHash (Task 25d; ZAP-0054 `request-kem-hash`) -----

    /// A zero `kemPkHash` (absent) lands for every UA kind: a single key (secp256k1), an `msig` (its accepted quorum) and
    /// `bls12381-multi` (its quorum, the real verifier); the views return the zero word.
    function test_kemPkHash_zero_accepted_everyKind() public {
        _kem(1, 1);
        _publish(_req(1, 0));
        (, bytes32 h,,,) = r.paymentRequestLatest(ua, 1, TOKEN);
        assertEq(h, 0, "single key");
        // an msig of two EOAs, both slots accepted; ALICE's signature is the quorum (threshold 1)
        (uint256 alice, uint256 bob) = (0xA11CE, 0xB0B);
        Member[] memory m = new Member[](2);
        m[0] = Member(UAKinds.EVM_EOA, _pad(vm.addr(alice)), 1);
        m[1] = Member(UAKinds.EVM_EOA, _pad(vm.addr(bob)), 1);
        bytes memory d = _msigKey(1, m);
        bytes32 mu = UACall.register(r, UAKinds.MSIG, d, _none(), "", "");
        r.acceptMembership(mu, _acceptEoaSig(d, alice));
        r.acceptMembership(mu, _acceptEoaSig(d, bob));
        bytes memory pk = _kemPk(1);
        uint16 a = _indexOf(d, _pad(vm.addr(alice)));
        IUARegistry.UASig memory s;
        s.members = new IUARegistry.MemberSig[](1);
        s.members[0] = IUARegistry.MemberSig(
            a, new IUARegistry.InnerSig[](0), _ecdsa(alice, UAKinds.paymentKemRecordDigest(mu, 1, 1, pk))
        );
        r.setPaymentKemKey(mu, 1, 1, UACall.kem(pk), s);
        Req memory q = _req(1, 0);
        s.members[0] = IUARegistry.MemberSig(a, new IUARegistry.InnerSig[](0), _ecdsa(alice, _digestOf(mu, q)));
        _sendTo(r, mu, q, s);
        (, h,,,) = r.paymentRequestLatest(mu, 1, TOKEN);
        assertEq(h, 0, "msig");
        assertEq(r.paymentRequestCount(mu, 1, TOKEN), 1);
        _kemPkHashZeroBls(pk, q);
    }

    /// `bls12381-multi`, 2 of 3, on its own registry of this chain word: a zero `kemPkHash` lands.
    /// A `bls12381-multi` group, 2 of 3, registered on its own registry of this chain word (the real verifier).
    function _blsRegistry(uint16 bk) internal returns (UARegistry rb, BlsMultiKit.Group memory g) {
        UARegistry.KindConfig[] memory c = new UARegistry.KindConfig[](1);
        c[0] = UARegistry.KindConfig(bk, address(new BlsMultiBls12381Verifier()), 330_000, false, 0);
        rb = _deploy(REG_BLS, chainUidA, address(0), false, BUDGET, address(0), true, c);
        uint256[] memory sks = new uint256[](3);
        uint16[] memory w = new uint16[](3);
        for (uint256 i; i < 3; ++i) {
            sks[i] = uint256(keccak256(abi.encode(uint256(26), i)))
                % 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
            w[i] = 1;
        }
        g = BlsMultiKit.group(sks, w, 2);
        assertEq(rb.register(bk, g.d, _none(), BlsMultiKit.pop(g, BlsMultiKit.popMsg(g.ua)), ""), g.ua);
    }

    function _kemPkHashZeroBls(bytes memory pk, Req memory q) internal {
        uint16 bk = 0x0121;
        (UARegistry rb, BlsMultiKit.Group memory g) = _blsRegistry(bk);
        IUARegistry.UASig memory bs;
        bytes32 m = UAKinds.uaMessage(bk, UAKinds.PURPOSE_PAYMENT_KEM, UAKinds.paymentKemRecordDigest(g.ua, 1, 1, pk));
        bs.signature = BlsMultiKit.sign(g, 3, m);
        rb.setPaymentKemKey(g.ua, 1, 1, UACall.kem(pk), bs);
        m = UAKinds.uaMessage(bk, UAKinds.PURPOSE_PAYMENT_KEM, _digestOf(g.ua, q));
        bs.signature = BlsMultiKit.sign(g, 3, m);
        _sendTo(rb, g.ua, q, bs);
        (, bytes32 h,,,) = rb.paymentRequestLatest(g.ua, 1, TOKEN);
        assertEq(h, 0, "bls12381-multi");
        assertEq(rb.paymentRequestCount(g.ua, 1, TOKEN), 1);
    }

    /// The positive control: a non-zero `kemPkHash` equal to the hash stored for `(ua, family, kemVersion)` lands, both
    /// families, and the views return it.
    function test_kemPkHash_ofVersion_accepted() public {
        for (uint8 f = 1; f <= 2; ++f) {
            _kem(f, 1);
            _kem(f, 2);
            Req memory q = _req(f, 0);
            (q.kemVersion, q.kemPkHash) = (2, _kh(2));
            _publish(q);
            (q.seq, q.kemVersion, q.kemPkHash) = (1, 1, _kh(1));
            _publish(q);
            (uint64 v, bytes32 h,,,) = r.paymentRequestLatest(ua, f, TOKEN);
            assertEq(v, 1);
            assertEq(h, _kh(1));
            assertEq(r.paymentRequests(ua, f, TOKEN, 0, 1)[0].kemPkHash, _kh(2));
        }
    }

    /// Another published version's hash, signed, is `UAPaymentRequestKey`: the registry pairs a request only with the key
    /// it holds for the request's version.
    function test_kemPkHash_ofAnotherVersion_refused() public {
        _kem(1, 1);
        _kem(1, 2);
        Req memory q = _req(1, 0);
        q.kemPkHash = _kh(2);
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAPaymentRequestKey.selector, _kh(2)));
        _publish(q);
        q.kemVersion = 2; // the control: the same hash under its own version
        _publish(q);
        assertEq(r.paymentRequestCount(ua, 1, TOKEN), 1);
    }

    /// The version's hash with one bit flipped (the lowest, the highest) is `UAPaymentRequestKey`; the hash itself lands.
    function test_kemPkHash_oneBitOff_refused() public {
        _kem(2, 1);
        Req memory q = _req(2, 0);
        uint256[2] memory bits = [uint256(0), 255];
        for (uint256 i; i < 2; ++i) {
            q.kemPkHash = _kh(1) ^ bytes32(uint256(1) << bits[i]);
            vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAPaymentRequestKey.selector, q.kemPkHash));
            _publish(q);
        }
        q.kemPkHash = _kh(1);
        _publish(q);
        assertEq(r.paymentRequestCount(ua, 2, TOKEN), 1);
    }

    /// The signature covers the word, zero included: a record signed with the word zero and sent with it set, and one
    /// signed with it set and sent with it zero, are `UAUnauthorized`; each with its own signature lands.
    function test_kemPkHash_signed() public {
        _kem(1, 1);
        Req memory z = _req(1, 0);
        Req memory h = _req(1, 0);
        h.kemPkHash = _kh(1);
        IUARegistry.UASig memory sz = _uaSig(_digest(z));
        IUARegistry.UASig memory sh = _uaSig(_digest(h));
        assertTrue(_digest(z) != _digest(h), "the digest binds the word");
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
        _send(h, sz);
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
        _send(z, sh);
        _send(z, sz);
        h.seq = 1;
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
        _send(h, sh); // signed at seq 0
        _publish(h);
        assertEq(r.paymentRequestCount(ua, 1, TOKEN), 2);
    }

    /// The views return the word: zero and set, in `paymentRequests` and `paymentRequestLatest`; `(0, 0, 0, "", "")` at count 0.
    function test_views_returnKemPkHash() public {
        _kem(2, 1);
        Req memory q = _req(2, 0);
        _publish(q);
        (q.seq, q.kemPkHash) = (1, _kh(1));
        _publish(q);
        IUARegistry.PaymentRequest[] memory l = r.paymentRequests(ua, 2, TOKEN, 0, 100);
        assertEq(l.length, 2);
        assertEq(l[0].kemPkHash, 0, "zero");
        assertEq(l[1].kemPkHash, _kh(1), "set");
        assertEq(l[1].kemVersion, 1);
        assertEq(l[1].k, 7);
        (uint64 v, bytes32 h, uint32 k, bytes memory aK, bytes memory sig) = r.paymentRequestLatest(ua, 2, TOKEN);
        assertEq(v, 1);
        assertEq(h, _kh(1));
        assertEq(k, 7);
        assertEq(aK, q.aK);
        assertEq(sig, l[1].sig);
        (v, h, k, aK, sig) = r.paymentRequestLatest(ua, 2, address(0xbeef));
        assertEq(v, 0);
        assertEq(h, 0);
        assertEq(k, 0);
        assertEq(aK.length, 0);
        assertEq(sig.length, 0);
    }

    /// The stored signature is one `SSTORE2.write` blob: an msig signature over 65,534 B is `SSTORE2WriteFailed`, one
    /// member fewer lands (ML-DSA-87 members, 4,627-byte signatures: 14 encode to 67,712 B, 13 to 62,880 B; an `msig` holds
    /// 16 at most).
    function test_signature_65534B_refused_oneMemberFewer_accepted() public {
        UARegistry.KindConfig[] memory c = new UARegistry.KindConfig[](1);
        c[0] = UARegistry.KindConfig(ML87, address(new PayAcceptAll()), 400_000, false, 0);
        UARegistry big = _deploy(REG_BIG, chainUidA, address(0), false, BUDGET, address(0), true, c);
        for (uint256 n = 14; n >= 13; --n) {
            (bytes32 m, IUARegistry.UASig memory s) = _bigMsig(big, n);
            bytes memory pk = _kemPk(1);
            big.setPaymentKemKey(m, 1, 1, UACall.kem(pk), s);
            bytes memory aK = new bytes(32);
            if (n == 14) {
                assertGt(abi.encode(s.members).length, 0xfffe);
                vm.expectRevert(SSTORE2.SSTORE2WriteFailed.selector);
                big.setPaymentRequest(m, 1, chainUidA, TOKEN, 0, 1, 0, 7, aK, s);
            } else {
                assertLe(abi.encode(s.members).length, 0xfffe);
                big.setPaymentRequest(m, 1, chainUidA, TOKEN, 0, 1, 0, 7, aK, s);
                (,,,, bytes memory sig) = big.paymentRequestLatest(m, 1, TOKEN);
                assertEq(sig, abi.encode(s.members), "the members, an empty tag");
            }
        }
    }

    /// An `n`-of-`n` msig of ML-DSA-87 members on `big` (every signature accepted) and a full set of 4,627-byte signatures.
    function _bigMsig(UARegistry big, uint256 n) internal returns (bytes32 m, IUARegistry.UASig memory s) {
        Member[] memory mem = new Member[](n);
        for (uint256 i; i < n; ++i) {
            bytes memory key = new bytes(2592);
            key[0] = bytes1(uint8(n));
            key[1] = bytes1(uint8(i));
            UACall.register(big, ML87, key, _none(), hex"01", "");
            mem[i] = Member(ML87, UAKinds.uaOf(ML87, key), 1);
        }
        bytes memory d = _msigKey(uint16(n), mem);
        s.members = new IUARegistry.MemberSig[](n);
        for (uint256 i; i < n; ++i) {
            s.members[i] = IUARegistry.MemberSig(uint16(i), new IUARegistry.InnerSig[](0), new bytes(4627));
        }
        m = UACall.register(big, UAKinds.MSIG, d, _none(), abi.encode(s.members), "");
    }

    /// The pinned layout a payer reads as words (CLI-SDK-0010): `UAStore.Layout` slot 30, keyed `(ua, family, token)`, an
    /// array of four-word elements: `{uint64 kemVersion, uint32 k, address sig}` (one word), `aK` in two words (family 1 the
    /// first only), then `kemPkHash` (Task 25d), a zero one never written (no new storage word).
    function test_layoutRows() public {
        _kem(1, 1);
        _kem(2, 1);
        for (uint8 f = 1; f <= 2; ++f) {
            Req memory q = _req(f, 0);
            for (uint256 i; i < q.aK.length; ++i) {
                q.aK[i] = bytes1(uint8(i + f));
            }
            bytes32 list =
                keccak256(abi.encode(TOKEN, keccak256(abi.encode(uint256(f), keccak256(abi.encode(ua, uint256(30)))))));
            bytes32 e0 = keccak256(abi.encode(list));
            for (uint32 j; j < 2; ++j) {
                (q.seq, q.kemPkHash) = (j, j == 0 ? bytes32(0) : _kh(1));
                bytes32 e = bytes32(uint256(e0) + 4 * j); // element j: four words
                vm.record();
                _publish(q);
                (, bytes32[] memory writes) = vm.accesses(address(r));
                assertEq(uint256(vm.load(address(r), list)), j + 1, "the list's length");
                uint256 w0 = uint256(vm.load(address(r), e));
                assertEq(uint64(w0), 1, "kemVersion, bytes 0-7");
                assertEq(uint32(w0 >> 64), 7, "k, bytes 8-11");
                address ptr = address(uint160(w0 >> 96));
                (,,,, bytes memory sig) = r.paymentRequestLatest(ua, f, TOKEN);
                assertEq(SSTORE2.read(ptr), sig, "the signature's SSTORE2 pointer, bytes 12-31");
                assertEq(vm.load(address(r), bytes32(uint256(e) + 1)), bytes32(_word(q.aK, 0)), "aK word 0");
                assertEq(
                    vm.load(address(r), bytes32(uint256(e) + 2)),
                    f == 1 ? bytes32(0) : bytes32(_word(q.aK, 32)),
                    "aK word 1"
                );
                bytes32 hs = bytes32(uint256(e) + 3);
                assertEq(vm.load(address(r), hs), q.kemPkHash, "kemPkHash, word 3");
                assertEq(_has(writes, hs), j == 1, "a zero kemPkHash writes no word, a set one its word");
            }
        }
    }

    function _has(bytes32[] memory l, bytes32 x) internal pure returns (bool) {
        for (uint256 i; i < l.length; ++i) {
            if (l[i] == x) return true;
        }
        return false;
    }

    function _word(bytes memory b, uint256 o) internal pure returns (bytes32 w) {
        assembly ("memory-safe") {
            w := mload(add(add(b, 32), o))
        }
    }

    /// Review A-25: each row of `payment_request.json` (clientkeys'), both families: forge reproduces the typehash, the
    /// `hashStruct` and the digest from the named fields, and `setPaymentRequest` accepts the row's signature and stores the
    /// record; the row with one field changed and the old signature is `UAUnauthorized`. Task 25d: per family a row with
    /// `kemPkHash` zero and one with it set to the hash of the family's `kemRecords` row, whose record lands first (its
    /// own signature).
    function test_requestDigest_rows() public {
        assertEq(vm.parseJsonBytes(vec, ".signer.keyData"), _pub(sk), "the row's key is the label's");
        assertEq(vm.parseJsonBytes32(vec, ".signer.ua"), ua);
        for (uint256 i; i < 2; ++i) {
            string memory p = string.concat(".kemRecords[", vm.toString(i), "]");
            (uint8 f, uint64 v, bytes memory pk) = _kemRow(p);
            IUARegistry.UASig memory ks;
            ks.signature = vm.parseJsonBytes(vec, string.concat(p, ".signature"));
            r.setPaymentKemKey(ua, f, v, UACall.kem(pk), ks);
        }
        for (uint256 i; i < 4; ++i) {
            string memory p = string.concat(".rows[", vm.toString(i), "]");
            Req memory q = _row(p);
            assertEq(q.f, i / 2 + 1, "family 1 then 2");
            if (i % 2 == 0) {
                assertEq(q.kemPkHash, 0, "the word zero");
            } else {
                (, bytes memory pk) = _kemPkOfRow(string.concat(".kemRecords[", vm.toString(i / 2), "]"));
                assertEq(q.kemPkHash, keccak256(pk), "the word set: the family's kemRecords row");
            }
            bytes32 h =
                UAKinds.paymentRequestHash(ua, q.f, q.chain, q.token, q.seq, q.kemVersion, q.kemPkHash, q.k, q.aK);
            assertEq(h, vm.parseJsonBytes32(vec, string.concat(p, ".hashStruct")), "hashStruct");
            assertEq(_digest(q), vm.parseJsonBytes32(vec, string.concat(p, ".digest")), "digest");
            assertEq(
                UAKinds.uaMessage(SECP, UAKinds.PURPOSE_PAYMENT_KEM, _digest(q)),
                vm.parseJsonBytes32(vec, string.concat(p, ".message")),
                "message"
            );
            (, bytes32 stored,) = r.paymentKemAt(ua, q.f, q.kemVersion);
            if (stored == 0) _kem(q.f, q.kemVersion);
            for (uint256 j = r.paymentRequestCount(ua, q.f, q.token); j < q.seq; ++j) {
                Req memory e = _req(q.f, uint32(j));
                e.token = q.token;
                e.kemVersion = q.kemVersion;
                _publish(e);
            }
            IUARegistry.UASig memory s;
            s.signature = vm.parseJsonBytes(vec, string.concat(p, ".signature"));
            // one field changed, the row's signature: refused
            Req memory x = _row(p);
            x.k += 1;
            vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
            _send(x, s);
            _send(q, s);
            (uint64 v, bytes32 kh, uint32 k, bytes memory aK, bytes memory sig) =
                r.paymentRequestLatest(ua, q.f, q.token);
            assertEq(v, q.kemVersion);
            assertEq(kh, q.kemPkHash);
            assertEq(k, q.k);
            assertEq(aK, q.aK);
            assertEq(sig, s.signature);
            assertEq(r.paymentRequestCount(ua, q.f, q.token), uint256(q.seq) + 1);
        }
    }

    function _kemPkOfRow(string memory p) internal view returns (uint64 v, bytes memory pk) {
        (, v, pk) = _kemRow(p);
    }

    /// Review C-1: each `UAPaymentKemRecord` row of `payment_request.json` (clientkeys'), both families: the registry's digest
    /// and message equal the row's, `setPaymentKemKey` accepts the row's signature and stores the record, and the same
    /// signature over another version is `UAUnauthorized`.
    function test_kemRecordDigest_rows() public {
        string memory t = vm.parseJsonString(vec, ".kemRecordType");
        assertEq(t, "UAPaymentKemRecord(bytes32 ua,uint8 family,uint64 version,uint8 scheme,bytes32 kemPkHash)");
        assertEq(keccak256(bytes(t)), UAKinds.UA_PAYMENT_KEM_RECORD_TYPEHASH);
        assertEq(vm.parseJsonBytes32(vec, ".kemRecordTypehash"), UAKinds.UA_PAYMENT_KEM_RECORD_TYPEHASH);
        for (uint256 i; i < 2; ++i) {
            string memory p = string.concat(".kemRecords[", vm.toString(i), "]");
            (uint8 f, uint64 v, bytes memory pk) = _kemRow(p);
            assertEq(f, i + 1, "family 1 then 2");
            bytes32 d = vm.parseJsonBytes32(vec, string.concat(p, ".digest"));
            assertEq(UAKinds.paymentKemRecordDigest(ua, f, v, pk), d, "digest");
            assertEq(
                UAKinds.uaMessage(SECP, UAKinds.PURPOSE_PAYMENT_KEM, d),
                vm.parseJsonBytes32(vec, string.concat(p, ".message")),
                "message"
            );
            IUARegistry.UASig memory s;
            s.signature = vm.parseJsonBytes(vec, string.concat(p, ".signature"));
            vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
            r.setPaymentKemKey(ua, f, v + 1, UACall.kem(pk), s);
            r.setPaymentKemKey(ua, f, v, UACall.kem(pk), s);
            (, bytes32 h, bytes memory sig) = r.paymentKemAt(ua, f, v);
            assertEq(h, keccak256(pk));
            assertEq(sig, s.signature);
        }
    }

    /// Review C-1: the row's registration with family 1's entry lands on a fresh registry by `register` (the entry's
    /// signature is the record row's); the entry's version changed, same signature: the whole registration reverts.
    function test_registrationRow_withEntry() public {
        UARegistry.KindConfig[] memory c = new UARegistry.KindConfig[](1);
        c[0] = UARegistry.KindConfig(SECP, address(new Secp256k1Verifier()), 400_000, false, 0);
        UARegistry r2 = _deploy(REG_C1, chainUidA, address(0), false, BUDGET, address(0), true, c);
        string memory g = ".registration";
        bytes memory key = vm.parseJsonBytes(vec, string.concat(g, ".keyData"));
        assertEq(key, _pub(sk));
        bytes memory pop = vm.parseJsonBytes(vec, string.concat(g, ".pop"));
        (uint8 f, uint64 v, bytes memory pk) = _kemRow(".kemRecords[0]");
        string memory e = string.concat(g, ".attrs.paymentKems[0]");
        assertEq(uint8(vm.parseJsonUint(vec, string.concat(e, ".family"))), f);
        assertEq(vm.parseJsonString(vec, string.concat(e, ".version")), vm.toString(v), "decimal digits");
        IUARegistry.UAAttrs memory a;
        a.paymentKems = new IUARegistry.UAPaymentKemAttr[](1);
        a.paymentKems[0].family = f;
        a.paymentKems[0].version = v + 1;
        a.paymentKems[0].kem = UACall.kem(pk);
        a.paymentKems[0].sig.signature = vm.parseJsonBytes(vec, string.concat(e, ".sig.signature"));
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
        UACall.register(r2, SECP, key, a, pop, "");
        a.paymentKems[0].version = v;
        assertEq(UACall.register(r2, SECP, key, a, pop, ""), ua);
        (, bytes32 h, bytes memory sig) = r2.paymentKemAt(ua, f, v);
        assertEq(h, keccak256(pk));
        assertEq(sig, a.paymentKems[0].sig.signature);
    }

    function _kemRow(string memory p) internal view returns (uint8 f, uint64 v, bytes memory pk) {
        string memory c = string.concat(p, ".record.");
        assertEq(vm.parseJsonBytes32(vec, string.concat(c, "ua")), ua);
        f = uint8(vm.parseJsonUint(vec, string.concat(c, "family")));
        v = uint64(vm.parseJsonUint(vec, string.concat(c, "version")));
        pk = vm.parseJsonBytes(vec, string.concat(c, "kemPk"));
    }

    function _row(string memory p) internal view returns (Req memory q) {
        string memory c = string.concat(p, ".record.");
        assertEq(vm.parseJsonBytes32(vec, string.concat(c, "ua")), ua);
        q.f = uint8(vm.parseJsonUint(vec, string.concat(c, "family")));
        q.chain = vm.parseJsonBytes32(vec, string.concat(c, "chainUid"));
        q.token = vm.parseJsonAddress(vec, string.concat(c, "token"));
        q.seq = uint32(vm.parseJsonUint(vec, string.concat(c, "seq")));
        q.kemVersion = uint64(vm.parseJsonUint(vec, string.concat(c, "kemVersion")));
        q.kemPkHash = vm.parseJsonBytes32(vec, string.concat(c, "kemPkHash"));
        q.k = uint32(vm.parseJsonUint(vec, string.concat(c, "k")));
        q.aK = vm.parseJsonBytes(vec, string.concat(c, "aK"));
        assertTrue(q.seq != 0 && q.kemVersion != 0 && q.k != 0 && q.token != address(0), "every other field non-zero");
    }
}
