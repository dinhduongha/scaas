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

/// ZAP-0054 / PQP-0080 (plan 2026-12-05-pqz-anonymity-l2 Task 25b): published payment requests, `setPaymentRequest` and its
/// views, families 1 and 2; the typed record against `smartcontracts/vectors/ua/payment_request.json` (clientkeys' rows).
/// A secp256k1 (0x0108) holder on its real verifier, its key `keccak256(label) mod n` (the vector's).
contract PaymentRequestTest is UARegistryBase {
    uint16 internal constant SECP = UAKinds.SECP256K1;
    uint16 internal constant ML87 = UAKinds.MLDSA87;
    uint256 internal constant N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    address internal constant REG_R = 0x5CA0000000000000000000000000000000000013;
    address internal constant REG_BIG = 0x5CA0000000000000000000000000000000000014;
    address internal constant REG_C1 = 0x5CA0000000000000000000000000000000000019;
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
        uint32 k;
        bytes aK;
    }

    function _digest(Req memory q) internal view returns (bytes32) {
        return UAKinds.paymentRequestDigest(ua, q.f, q.chain, q.token, q.seq, q.kemVersion, q.k, q.aK);
    }

    function _send(Req memory q, IUARegistry.UASig memory s) internal {
        r.setPaymentRequest(ua, q.f, q.chain, q.token, q.seq, q.kemVersion, q.k, q.aK, s);
    }

    function _req(uint8 f, uint32 seq) internal view returns (Req memory q) {
        q = Req(f, chainUidA, TOKEN, seq, 1, 7, new bytes(f == 1 ? 32 : 64));
        q.aK[0] = 0xa1;
    }

    function _publish(Req memory q) internal {
        _send(q, _uaSig(_digest(q)));
    }

    // ----- pins -----

    function test_setPaymentRequestSelectorIsPinned() public pure {
        assertEq(UARegistry.setPaymentRequest.selector, bytes4(0x55904983));
        assertEq(
            UARegistry.setPaymentRequest.selector,
            bytes4(
                keccak256(
                    "setPaymentRequest(bytes32,uint8,bytes32,address,uint32,uint64,uint32,bytes,(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[]))"
                )
            )
        );
    }

    function test_UAPaymentRequestRecordTypehashIsPinned() public view {
        string memory t = vm.parseJsonString(vec, ".type");
        assertEq(
            t,
            "UAPaymentRequestRecord(bytes32 ua,uint8 family,bytes32 chainUid,address token,uint32 seq,uint64 kemVersion,uint32 k,bytes aK)"
        );
        assertEq(UAKinds.UA_PAYMENT_REQUEST_RECORD_TYPEHASH, keccak256(bytes(t)));
        assertEq(
            UAKinds.UA_PAYMENT_REQUEST_RECORD_TYPEHASH,
            0xa02d6f3b1d5c7d39fa8797c4ba23c510b170dac6df64637e9cb0aec11b03e629
        );
        assertEq(vm.parseJsonBytes32(vec, ".typehash"), UAKinds.UA_PAYMENT_REQUEST_RECORD_TYPEHASH);
        assertEq(vm.parseJsonBytes32(vec, ".purpose"), UAKinds.PURPOSE_PAYMENT_KEM);
    }

    // ----- the write entry -----

    /// ZAP-0054's checks in order, each against a request that fails every later one too.
    function test_requestChecks_inOrder() public {
        _kem(1, 1);
        _publish(_req(1, 0));
        Req memory q = Req(0, bytes32(uint256(1)), address(0), 9, 2, 7, new bytes(5));
        IUARegistry.UASig memory none;
        bytes32 other = UAKinds.uaOf(SECP, _pub(sk + 1));
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, other));
        r.setPaymentRequest(other, q.f, q.chain, q.token, q.seq, q.kemVersion, q.k, q.aK, none);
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
            (,, bytes memory aK,) = r.paymentRequestLatest(ua, f, TOKEN);
            assertEq(aK.length, f == 1 ? 32 : 64);
            assertEq(aK, _req(f, 0).aK);
        }
    }

    function test_latest_atCountZero() public {
        (uint64 v, uint32 k, bytes memory aK, bytes memory sig) = r.paymentRequestLatest(ua, 1, TOKEN);
        assertEq(v, 0);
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
        (uint64 v, uint32 k,,) = r.paymentRequestLatest(ua, 2, TOKEN);
        assertEq(v, 4);
        assertEq(k, 8);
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
                big.setPaymentRequest(m, 1, chainUidA, TOKEN, 0, 1, 7, aK, s);
            } else {
                assertLe(abi.encode(s.members).length, 0xfffe);
                big.setPaymentRequest(m, 1, chainUidA, TOKEN, 0, 1, 7, aK, s);
                (,,, bytes memory sig) = big.paymentRequestLatest(m, 1, TOKEN);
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
    /// array of `{uint64 kemVersion, uint32 k, address sig}` (one word) and `aK` in two words (family 1 the first only).
    function test_layoutRows() public {
        _kem(1, 1);
        _kem(2, 1);
        for (uint8 f = 1; f <= 2; ++f) {
            Req memory q = _req(f, 0);
            for (uint256 i; i < q.aK.length; ++i) {
                q.aK[i] = bytes1(uint8(i + f));
            }
            _publish(q);
            bytes32 list =
                keccak256(abi.encode(TOKEN, keccak256(abi.encode(uint256(f), keccak256(abi.encode(ua, uint256(30)))))));
            assertEq(uint256(vm.load(address(r), list)), 1, "the list's length");
            bytes32 e = keccak256(abi.encode(list)); // element 0: three words
            uint256 w0 = uint256(vm.load(address(r), e));
            assertEq(uint64(w0), 1, "kemVersion, bytes 0-7");
            assertEq(uint32(w0 >> 64), 7, "k, bytes 8-11");
            address ptr = address(uint160(w0 >> 96));
            (,,, bytes memory sig) = r.paymentRequestLatest(ua, f, TOKEN);
            assertEq(SSTORE2.read(ptr), sig, "the signature's SSTORE2 pointer, bytes 12-31");
            assertEq(vm.load(address(r), bytes32(uint256(e) + 1)), bytes32(_word(q.aK, 0)), "aK word 0");
            assertEq(
                vm.load(address(r), bytes32(uint256(e) + 2)),
                f == 1 ? bytes32(0) : bytes32(_word(q.aK, 32)),
                "aK word 1"
            );
        }
    }

    function _word(bytes memory b, uint256 o) internal pure returns (bytes32 w) {
        assembly ("memory-safe") {
            w := mload(add(add(b, 32), o))
        }
    }

    /// Review A-25: each row of `payment_request.json` (clientkeys'), both families: forge reproduces the typehash, the
    /// `hashStruct` and the digest from the named fields, and `setPaymentRequest` accepts the row's signature and stores the
    /// record; the row with one field changed and the old signature is `UAUnauthorized`.
    function test_requestDigest_rows() public {
        assertEq(vm.parseJsonBytes(vec, ".signer.keyData"), _pub(sk), "the row's key is the label's");
        assertEq(vm.parseJsonBytes32(vec, ".signer.ua"), ua);
        for (uint256 i; i < 2; ++i) {
            string memory p = string.concat(".rows[", vm.toString(i), "]");
            Req memory q = _row(p);
            assertEq(q.f, i + 1, "family 1 then 2");
            bytes32 h = UAKinds.paymentRequestHash(ua, q.f, q.chain, q.token, q.seq, q.kemVersion, q.k, q.aK);
            assertEq(h, vm.parseJsonBytes32(vec, string.concat(p, ".hashStruct")), "hashStruct");
            assertEq(_digest(q), vm.parseJsonBytes32(vec, string.concat(p, ".digest")), "digest");
            assertEq(
                UAKinds.uaMessage(SECP, UAKinds.PURPOSE_PAYMENT_KEM, _digest(q)),
                vm.parseJsonBytes32(vec, string.concat(p, ".message")),
                "message"
            );
            _kem(q.f, q.kemVersion);
            for (uint32 j; j < q.seq; ++j) {
                Req memory e = _req(q.f, j);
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
            (uint64 v, uint32 k, bytes memory aK, bytes memory sig) = r.paymentRequestLatest(ua, q.f, q.token);
            assertEq(v, q.kemVersion);
            assertEq(k, q.k);
            assertEq(aK, q.aK);
            assertEq(sig, s.signature);
            assertEq(r.paymentRequestCount(ua, q.f, q.token), uint256(q.seq) + 1);
        }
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
        q.k = uint32(vm.parseJsonUint(vec, string.concat(c, "k")));
        q.aK = vm.parseJsonBytes(vec, string.concat(c, "aK"));
        assertTrue(q.seq != 0 && q.kemVersion != 0 && q.k != 0 && q.token != address(0), "every field non-zero");
    }
}
