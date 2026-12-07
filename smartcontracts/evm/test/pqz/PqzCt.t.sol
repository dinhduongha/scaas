// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzMock} from "./helpers/PqzMock.sol";
import {PqzCt} from "../../src/pqz/PqzCt.sol";
import {PqzSafety} from "../../src/pqz/PqzSafety.sol";
import {PqzCtHarness} from "./helpers/PqzCtHarness.sol";
import {PqzCore} from "../../src/pqz/PqzCore.sol";
import {PqzSet} from "../../src/pqz/PqzSet.sol";

/// `PqzCt` on the P6e vectors of the build's set (P6g plan Task 2, D6), the P46 stored form, and `PqzSafety`.
contract PqzCtTest is PqzMock {
    PqzCtHarness internal h;
    bytes internal stmt; // statement_transfer.json row 0 (R_TX: header ‖ pk_f ‖ pk_t ‖ pk_a ‖ T ‖ u ‖ v_t ‖ v_f ‖ v_a)

    function setUp() public {
        h = new PqzCtHarness();
        stmt = _vecHex("statement_transfer.json", ".rows[0].stmt");
    }

    function _T() internal view returns (bytes memory) {
        return _slice(stmt, 640 + 3 * PqzCt.PK, PqzCt.CT); // u_T ‖ v_T
    }

    /// u ‖ v_t of the transfer's out
    function _X() internal view returns (bytes memory) {
        uint256 u = 640 + 3 * PqzCt.PK + PqzCt.CT;
        return bytes.concat(_slice(stmt, u, PqzCt.PK), _slice(stmt, u + PqzCt.PK, PqzCt.V));
    }

    /// The test's own `− Trivial(m)` (the library has no use for it): v[i] −= Δ·digit_i mod q.
    function _subTrivial(bytes memory c, uint256 m) internal pure returns (bytes memory r) {
        r = bytes.concat(c);
        for (uint256 i; i < 16; ++i) {
            uint256 o = PqzCt.PK + 8 * i;
            uint256 x = uint64(bytes8(_word8(r, o)));
            x = (x + PqzCt.Q - (PqzCt.DELTA * ((m >> (4 * i)) & 15)) % PqzCt.Q) % PqzCt.Q;
            for (uint256 k; k < 8; ++k) {
                r[o + k] = bytes1(uint8(x >> (8 * (7 - k))));
            }
        }
    }

    function _word8(bytes memory b, uint256 o) internal pure returns (bytes8 w) {
        for (uint256 k; k < 8; ++k) {
            w |= bytes8(b[o + k]) >> (8 * k);
        }
    }

    /// T of the vector = Enc_F(1,000,000; 0x61…) + Trivial(1000) = enc.json ops[0]; T − Trivial(1000) is rows[0]
    /// (u by keccak, v exactly); rows[0] − Trivial(1000) is ops[1]; `addTrivial` takes it back to T.
    function test_trivialAgainstVectors() public view {
        bytes memory t = _T();
        assertEq(keccak256(t), bytes32(_vecHex("enc.json", ".ops[0].ct_keccak")), "T = Enc + Trivial(1000)");
        bytes memory row0 = _subTrivial(t, 1000);
        assertEq(keccak256(_slice(row0, 0, PqzCt.PK)), bytes32(_vecHex("enc.json", ".rows[0].u_keccak")));
        assertEq(_slice(row0, PqzCt.PK, PqzCt.V), _vecHex("enc.json", ".rows[0].legs[0].v"));
        assertEq(keccak256(_subTrivial(row0, 1000)), bytes32(_vecHex("enc.json", ".ops[1].ct_keccak")));
        bytes[] memory none = new bytes[](0);
        assertEq(h.sum(row0, none, none, 1000), t, "addTrivial(1000) + reduce");
        assertEq(h.sum(t, none, none, 0), t, "Trivial(0) is the identity");
        assertEq(keccak256(_packed(new bytes(PqzCt.CT))), PqzCt.ZERO_HASH, "ZERO_HASH: the packed Trivial(0)");
        assertEq(PqzCt.stored(bytes32(0)), PqzCt.ZERO_HASH);
    }

    /// 16 ciphertexts in and out again (`INLINE_MAX`, the rollover's 16), mod q exact.
    function test_sumsAreExact() public view {
        bytes memory t = _T();
        bytes memory x = _X();
        bytes[] memory xs = new bytes[](16);
        for (uint256 i; i < 16; ++i) {
            xs[i] = x;
        }
        bytes[] memory none = new bytes[](0);
        bytes memory up = h.sum(t, xs, none, 0);
        assertTrue(keccak256(up) != keccak256(t));
        assertEq(h.sum(up, none, xs, 0), t, "(T + 16 X) - 16 X = T");
        assertEq(h.sum(t, xs, xs, 0), t, "T + 16 X - 16 X in one pass");
        bytes[] memory one = new bytes[](1);
        one[0] = t;
        assertEq(h.sum(x, one, none, 7), h.sum(t, _arr(x), none, 7), "commutative, with a plain term");
        assertEq(h.sum(new bytes(PqzCt.CT), _arr(t), _arr(t), 0), new bytes(PqzCt.CT), "x - x = 0");
        assertTrue(h.canonical(up));
    }

    function _arr(bytes memory b) internal pure returns (bytes[] memory a) {
        a = new bytes[](1);
        a[0] = b;
    }

    function test_canonical() public view {
        bytes memory c = _T();
        assertTrue(h.canonical(c));
        bytes memory bad = bytes.concat(c);
        // coefficient 5 := q
        uint256 q = PqzCt.Q;
        for (uint256 k; k < 8; ++k) {
            bad[40 + k] = bytes1(uint8(q >> (8 * (7 - k))));
        }
        assertFalse(h.canonical(bad));
        for (uint256 k; k < 8; ++k) {
            bad[40 + k] = bytes1(uint8((q - 1) >> (8 * (7 - k))));
        }
        assertTrue(h.canonical(bad));
        bad[PqzCt.CT - 8] = 0xff; // the last coefficient ≥ 2^56
        assertFalse(h.canonical(bad));
        assertFalse(h.canonical(new bytes(31)), "not whole words");
        assertTrue(h.canonical(""));
    }

    // ------------------------------------------------------------------ the stored form (P46, plan 5h Task 8d part 2)

    /// A ciphertext: random coefficients `< q` (mode 0), all `q − 1` (1), all zero (2).
    function _ct(uint256 seed, uint256 mode) internal pure returns (bytes memory c) {
        c = new bytes(PqzCt.CT);
        for (uint256 o; o < PqzCt.CT; o += 32) {
            uint256 w;
            for (uint256 k; k < 4; ++k) {
                uint256 x =
                    mode == 0 ? uint256(keccak256(abi.encode(seed, o, k))) % PqzCt.Q : mode == 1 ? PqzCt.Q - 1 : 0;
                w = w << 64 | x;
            }
            assembly ("memory-safe") { mstore(add(add(c, 32), o), w) }
        }
    }

    function _roundTrip(bytes memory c) internal pure {
        bytes memory p = _packed(c);
        assertEq(p.length, PqzCt.CTP, "packed length");
        assertEq(keccak256(PqzCt.unpackCt(p)), keccak256(c), "round trip");
    }

    /// Every canonical ciphertext packs to `CTP` bytes and unpacks to itself: random, all `q − 1`, all zero.
    function test_pack_roundTrip(uint256 seed) public pure {
        _roundTrip(_ct(seed, 0));
    }

    function test_pack_roundTripEdges() public pure {
        _roundTrip(_ct(0, 1));
        _roundTrip(_ct(0, 2));
    }

    /// The stored stream is the coefficients' `B`-bit fields concatenated big-endian, coefficient 0 first (what an
    /// off-chain reader of a blob, a hint or `accHash` unpacks; pq-zero-knowledge.md §8.1): checked bit by bit here.
    function test_pack_layout() public pure {
        bytes memory c = _ct(7, 0);
        bytes memory p = _packed(c);
        uint256 b = PqzSet.PACK_BITS;
        for (uint256 i; i < 64; ++i) {
            // the first 64 coefficients (16 groups)
            uint256 x = uint64(bytes8(_word8(c, 8 * i)));
            for (uint256 k; k < b; ++k) {
                uint256 bit = b * i + k; // stream bit, MSB first
                uint256 got = (uint8(p[bit / 8]) >> (7 - bit % 8)) & 1;
                assertEq(got, (x >> (b - 1 - k)) & 1, "stream bit");
            }
        }
    }

    /// The sizes of the stored form at the build's set, and the headroom the unreduced sums rely on: `B = ⌈log2 q⌉`
    /// (q < 2^B, so an all-ones field is never a coefficient: no `acc` slot stores 0); a rollover's lanes `< 2^64` with
    /// `ROLL_MAX + 1` terms; the accumulators' `B`-bit carry gaps hold far more than `ROLL_MAX` terms; a debit's window
    /// (`acc`, `INLINE_MAX` entries, `Trivial(shieldIn)`) within the lanes too.
    function test_pack_sizesAndHeadroom() public pure {
        uint256 b = PqzSet.PACK_BITS;
        assertTrue(PqzCt.Q < 1 << b && PqzCt.Q > 1 << (b - 1), "B = ceil(log2 q)");
        assertEq(b % 2, 0, "a packed word is whole bytes");
        assertEq(PqzCt.CTP, PqzCt.CT * b / 64, "CTP = CT * B / 64");
        assertEq(PqzCt.ACC_WORDS, (PqzCt.CTP + 31) / 32, "acc slots");
        assertEq(PqzCore.HALF_WORDS + (PqzCt.ACC_WORDS - PqzCore.HALF_WORDS), PqzCt.ACC_WORDS);
        assertLt((PqzCore.ROLL_MAX + 1) * PqzCt.Q, 1 << 64, "rollover lanes < 2^64");
        assertLt(PqzCore.ROLL_MAX, 1 << b, "accumulator carry gaps");
        assertLt((PqzCore.INLINE_MAX + 2) * PqzCt.Q, 1 << 64, "debit lanes < 2^64");
        assertLt(PqzCt.DELTA * 15, PqzCt.Q, "Trivial digits");
    }

    // ------------------------------------------------------------------ PqzSafety

    /// Owner ruling 2026-10-31: no chain allowlist; the self-test alone decides, whatever the chain id.
    function test_safetyNoChainLock() public {
        uint256[4] memory ids = [uint256(31337), 22779, 22777, 987654321];
        for (uint256 i; i < ids.length; ++i) {
            vm.chainId(ids[i]);
            vm.clearMockedCalls();
            assertFalse(PqzSafety.selfTest(PQZ), "no precompile: refused");
            vm.expectRevert(abi.encodeWithSelector(PqzSafety.SelfTestFailed.selector, PQZ));
            this.requireSelfTest();
            vm.mockCall(PQZ, hex"0600000000", abi.encode(PqzSafety.SELFTEST));
            assertTrue(PqzSafety.selfTest(PQZ), "precompile: accepted");
            this.requireSelfTest();
        }
    }

    function requireSelfTest() external view {
        PqzSafety.requireSelfTest(PQZ);
    }

    /// The ids at the build's set (plan 5h Task 8d, CTR-PQZ-0009): its PQZL id, its PQZH id only where the set has PQZH;
    /// the retired PQZL v2 .. v6 and split-v1, PQZH v1 .. v3 and the STARK backup id, every set's split id (CTR-PQZ-0038: no precompile's), the zero word and every other set's ids refused.
    function test_ids() public pure {
        assertEq(PqzSafety.PQZL_ID, PqzSet.PQZL_ID);
        assertTrue(PqzSafety.isPsid(PqzSet.PQZL_ID));
        assertEq(PqzSafety.isPsid(PqzSet.PQZH_ID), PqzSet.HAS_PQZH, "PQZH iff the set has it");
        if (!PqzSet.HAS_PQZH) assertEq(PqzSet.PQZH_ID, bytes32(0), "no PQZH: the zero word");
        assertFalse(PqzSafety.isPsid(0));
        bytes32[38] memory all = [
            bytes32(0x2e07e6ed1fd303a08c89b3eab6e8423fdfb8f31202958dd682a0619313798c2f), // retired PQZL v2
            0x8079d65b5e5c15e330f7e65c875776dfc1b0f6c93ced90c045e83865d116baef, // retired PQZL v3
            0x0a47a7689250ba178a52ad5972cdd9153358c022cb694c08d2389e82de2fead4, // retired PQZH v1
            0x19fad50a2dfdd6351dd0d52203ad440d7e6d5b345641f877bfcd7382079a326d, // retired n2048-kmax1024 PQZL v4
            0x9d945089e2a5c39b287888bcd87974934d20181176465b1ab099b5cd1ca7dca4, // retired n2048-kmax1024 PQZH v2
            0x15d16d775baed2374e6e41fd153eb6d0cfc75b3b59a7057943be2338e0cb608a, // retired n2304-kmax4096 PQZL v4
            0xe4bc6d17ac1395670158d149b01898476ea32ffa482ce3f4c3f495d6b9885730, // retired n2304-kmax4096 PQZH v2
            0xa3db21fc14c959e7e48b795b0819c0e856a0689765c80bda291602b6ff70262d, // retired n2560-kmax16384 PQZL v4
            0xe83ad1daa5aab5ebf86d484b303e607d76233c680ce87dd0b627021c48109851, // retired n2560-kmax16384 PQZH v2
            0x9d23a0de6403d1a37aefcf61821fcfb46dc53021d12a9232467b570ac3bd53a3, // retired n2816-kmax65536 PQZL v4
            0xc752e7f57778114dbfaac5d43843577b54e13e3ed162517145a37b5a3ec6cdfe, // retired n2048-kmax1024 PQZL v5
            0x56293621ce64083ca3165d7972b4108a1195f7bf41f1918df6d6d4da1da7df5d, // retired n2048-kmax1024 PQZH v3
            0xef1ffbcbd05394f8276e50a6c254022edf53bbd08a56e22aadddac2b9b90336e, // retired n2304-kmax4096 PQZL v5
            0x046859a8592a38d374195f4cddc102ff54656c6e14c6dcfa2eeafd2724944ead, // retired n2304-kmax4096 PQZH v3
            0xeacf34a3a8b6b5aff9be26e24ec03176e2699784c4ff8a1b4c8921cb09276882, // retired n2560-kmax16384 PQZL v5
            0xc93f3bdd8f3f503e22e60a2815b7ca685778509a2cfd380d6d954e68ec3f3662, // retired n2560-kmax16384 PQZH v3
            0xa801f5c4697a35a88b90a28249d73cf2e1634d8875bf1a5f6af6c283ac8e8aa9, // retired n2816-kmax65536 PQZL v5
            0xa626d57bc790f063db680c5a8263922da2ad9922b8798edce10b4879afd222ee, // retired n2048-kmax1024 PQZL v6
            0x41852bdcad5a49d19e7a054f1a658373a97126e7db09bd8f51aaab8d19a504fc, // retired n2304-kmax4096 PQZL v6
            0x53aa68704b996ebee81c257c513ea3c114ed04137b5e8b1ba94cfc95e3d83841, // retired n2560-kmax16384 PQZL v6
            0x7a3e76790c331d1ff5b7b8e9897e876dc11773afed874fcd65c145aeba1da28f, // retired n2816-kmax65536 PQZL v6
            0x953512b6ca1f8fa48f1d528d2a8adef99ca3b78c50cd6e0ea573ad85e38f49c0, // retired n2048-kmax1024 PQZL split-v1
            0xbcebf7a099a5a1398e0be05c15ca9dd5ea9bcec4819f950b6946735eb9d87a43, // retired n2304-kmax4096 PQZL split-v1
            0x296b284fbf843c457b2b627d4fea847bc7be52fb0e3f9b142bf2249f37cdb74e, // retired n2560-kmax16384 PQZL split-v1
            0xf4dcd2f646d99936b73878c9b3767af0ecc3161ac63b431e4a1e170c86c257fb, // retired n2816-kmax65536 PQZL split-v1
            0xef784a3afe1facd2ade10fd9ca7ee529eda93185cc8f42f6cc642711f5d7a68e, // n2048-kmax1024 PQZL v7
            0x3cf01f8334f4a200471100233fa0d85944e60830d1dc8873577a31d4dff58439, // n2048-kmax1024 PQZH v4
            0x9c2af7b34ebe5caa56fdfc4b1e520a53aa2d23bcea20e94119c8ab15b0f1e0e2, // n2304-kmax4096 PQZL v7
            0x13c3adfc75c8afc38883b91793de43f4c22bcdd9c12da1af04b64c893fed70d6, // n2304-kmax4096 PQZH v4
            0x38f22619d8ece38f4ab290e7f4cab4c5e3f421e3b41e3792ae42ad51ed632931, // n2560-kmax16384 PQZL v7
            0x4b2d2ff295d42a34f415c1c99a0df73b68a59496ff97168335c380b90a9a9ba7, // n2560-kmax16384 PQZH v4
            0x5950f4e3f09adb8fa7fcec43632c8c834d34f58aec35c245520a20b1d9a23526, // n2816-kmax65536 PQZL v7
            // CTR-PQZ-0038: the split ids are no precompile's (OFFCHAIN only), at their own set too
            0x5be7c3642c1c2463f58a450e183b887449cd7ecb1529c6163ee825e50d2db716, // n2048-kmax1024 PQZL split-v2
            0x63c37fa44773530621cbda7993baa450a3212626bd798e91b78a95fbfd6a3194, // n2304-kmax4096 PQZL split-v2
            0x0e5b99cd87824a3e13c66f083b333294b10db7eacc41d976adeeb7dfe4e2d2ff, // n2560-kmax16384 PQZL split-v2
            0xfd7f2bda9af72cc6845dd5e3318902d9ae2b8157f9e9c9906cfc07c1717ae4b2, // n2816-kmax65536 PQZL split-v2
            0xaa1f92ddc5763201c2582c8387bd6513842e52779310d6bcf39a7fec99284304, // retired STARK backup
            bytes32(0)
        ];
        uint256 own;
        for (uint256 i; i < all.length; ++i) {
            bool mine = all[i] != 0 && (all[i] == PqzSet.PQZL_ID || (PqzSet.HAS_PQZH && all[i] == PqzSet.PQZH_ID));
            if (mine) ++own;
            assertEq(PqzSafety.isPsid(all[i]), mine);
        }
        assertEq(own, PqzSet.HAS_PQZH ? 2 : 1, "the set's own ids are in the list");
    }

    function test_selfTest() public {
        assertFalse(PqzSafety.selfTest(PQZ), "empty account");
        _mockSelfTest();
        assertTrue(PqzSafety.selfTest(PQZ));
        vm.mockCall(PQZ, hex"0600000000", abi.encode(uint256(PqzSafety.SELFTEST) ^ 1));
        assertFalse(PqzSafety.selfTest(PQZ), "another word");
        vm.mockCall(PQZ, hex"0600000000", abi.encodePacked(PqzSafety.SELFTEST, uint8(0)));
        assertFalse(PqzSafety.selfTest(PQZ), "33 bytes");
        vm.mockCallRevert(PQZ, hex"0600000000", "");
        assertFalse(PqzSafety.selfTest(PQZ), "revert");
    }
}
