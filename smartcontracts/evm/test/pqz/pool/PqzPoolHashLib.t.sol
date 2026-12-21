// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {PqzPoolHashMds} from "../../../src/pqz/pool/PqzPoolHashMds.sol";
import {PqzPoolHashP2} from "../../../src/pqz/pool/PqzPoolHashP2.sol";
import {PqzPoolPermMds} from "../../../src/pqz/pool/PqzPoolPermMds.sol";
import {PqzPoolPermP2} from "../../../src/pqz/pool/PqzPoolPermP2.sol";
import {
    PqzPoolDigest,
    PqzPoolDigestLib,
    PoolNotCanonical,
    PoolUnsupportedSet
} from "../../../src/pqz/pool/PqzPoolTypes.sol";

/// The pool hash libraries (PQP-0010, PQP-0011; pqz-pool L2 Task 4) against the generator's rows of the build's set
/// (`hash-{mds,p2}.json`), the notes' leaves and labels (`notes.json`, `derive.json`), and PQP-0008's digest packing. At a
/// set without the pool hash every entry refuses with `PoolUnsupportedSet()`. UNAUDITED.
contract PqzPoolHashLibTest is Test {
    uint256 internal constant M32 = (1 << 32) - 1;

    function _path(string memory f) internal view returns (string memory) {
        return string.concat(vm.projectRoot(), "/../vectors/pqz-pool/", PqzSet.NAME, "/", f);
    }

    function _p2(string memory j, string memory k) internal pure returns (bool) {
        return keccak256(bytes(vm.parseJsonString(j, string.concat(k, ".matrix")))) == keccak256("p2");
    }

    function _w8(string memory j, string memory k) internal pure returns (uint256[8] memory o) {
        uint256[] memory a = vm.parseJsonUintArray(j, k);
        require(a.length == 8, k);
        for (uint256 i; i < 8; ++i) {
            o[i] = a[i];
        }
    }

    function _w6(string memory j, string memory k) internal pure returns (uint256[6] memory o) {
        uint256[] memory a = vm.parseJsonUintArray(j, k);
        require(a.length == 6, k);
        for (uint256 i; i < 6; ++i) {
            o[i] = a[i];
        }
    }

    function _has(string memory j, string memory k) internal view returns (bool) {
        return vm.keyExistsJson(j, k);
    }

    function _row(string memory a, uint256 i) internal pure returns (string memory) {
        return string.concat(a, "[", vm.toString(i), "]");
    }

    function _compress(bool p2, uint256[8] memory l, uint256[8] memory r) internal pure returns (uint256[8] memory) {
        return p2 ? PqzPoolHashP2.compress(l, r) : PqzPoolHashMds.compress(l, r);
    }

    function _sponge(bool p2, uint8 tag, uint256[6] memory dom, uint256[] memory m)
        internal
        pure
        returns (uint256[8] memory)
    {
        return p2 ? PqzPoolHashP2.sponge(tag, dom, m) : PqzPoolHashMds.sponge(tag, dom, m);
    }

    function _tcompress(bool p2, uint8 tag, uint256[8] memory x, uint256[8] memory y, uint256[6] memory dom)
        internal
        pure
        returns (uint256[8] memory)
    {
        return p2 ? PqzPoolHashP2.tcompress(tag, x, y, dom) : PqzPoolHashMds.tcompress(tag, x, y, dom);
    }

    function _eq8(uint256[8] memory a, uint256[8] memory b, string memory what) internal pure {
        for (uint256 i; i < 8; ++i) {
            assertEq(a[i], b[i], what);
        }
    }

    function _hashFile(bool p2) internal view returns (string memory) {
        return vm.readFile(_path(p2 ? "hash-p2.json" : "hash-mds.json"));
    }

    // ---- the hash rows, both matrices ----

    function _compressRows(bool p2) internal view returns (uint256 n) {
        string memory j = _hashFile(p2);
        for (; _has(j, _row(".compress", n)); ++n) {
            string memory k = _row(".compress", n);
            _eq8(
                _compress(p2, _w8(j, string.concat(k, ".left")), _w8(j, string.concat(k, ".right"))),
                _w8(j, string.concat(k, ".output")),
                k
            );
        }
    }

    function test_compressRows() public view {
        if (!PqzSet.HAS_POOL) return; // test_noPoolSet_reverts
        assertGe(_compressRows(false), 4, "every mds compress row");
        assertGe(_compressRows(true), 4, "every p2 compress row");
    }

    function _spongeRows(bool p2) internal view returns (uint256 tags) {
        string memory j = _hashFile(p2);
        for (uint256 n; _has(j, _row(".sponge", n)); ++n) {
            string memory k = _row(".sponge", n);
            uint256 tag = vm.parseJsonUint(j, string.concat(k, ".tag"));
            uint256[] memory m = vm.parseJsonUintArray(j, string.concat(k, ".input"));
            assertEq(m.length, vm.parseJsonUint(j, string.concat(k, ".len")), k);
            _eq8(_sponge(p2, uint8(tag), _w6(j, string.concat(k, ".dom")), m), _w8(j, string.concat(k, ".output")), k);
            tags |= 1 << tag;
        }
    }

    function test_spongeRows_perTag() public view {
        if (!PqzSet.HAS_POOL) return;
        // the file's sponge tags: 1, 2, 4, 5, 6, 8, 13
        uint256 want = (1 << 1) | (1 << 2) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 8) | (1 << 13);
        assertEq(_spongeRows(false), want, "mds sponge tags");
        assertEq(_spongeRows(true), want, "p2 sponge tags");
    }

    function _tcompressRows(bool p2) internal view returns (uint256 tags) {
        string memory j = _hashFile(p2);
        for (uint256 n; _has(j, _row(".tcompress", n)); ++n) {
            string memory k = _row(".tcompress", n);
            uint256 tag = vm.parseJsonUint(j, string.concat(k, ".tag"));
            _eq8(
                _tcompress(
                    p2,
                    uint8(tag),
                    _w8(j, string.concat(k, ".x")),
                    _w8(j, string.concat(k, ".y")),
                    _w6(j, string.concat(k, ".dom"))
                ),
                _w8(j, string.concat(k, ".output")),
                k
            );
            tags |= 1 << tag;
        }
        // the LINEAGE nullifier and its two negatives (R-1, R-2)
        string memory g = ".lineage";
        uint256[8] memory nk = _w8(j, string.concat(g, ".nk"));
        uint256[8] memory rho = _w8(j, string.concat(g, ".rho"));
        _eq8(_tcompress(p2, 10, rho, nk, _w6(j, string.concat(g, ".dom"))), _w8(j, string.concat(g, ".nf")), g);
        _eq8(
            _tcompress(p2, 10, nk, rho, _w6(j, string.concat(g, ".dom"))),
            _w8(j, string.concat(g, ".nfOldOrder")),
            "lineage old order"
        );
    }

    function test_tcompressRows_perTag() public view {
        if (!PqzSet.HAS_POOL) return;
        // the file's tagged-compression tags: 3, 7, 9, 10, 11, 12, 14
        uint256 want = (1 << 3) | (1 << 7) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 12) | (1 << 14);
        assertEq(_tcompressRows(false), want, "mds tcompress tags");
        assertEq(_tcompressRows(true), want, "p2 tcompress tags");
    }

    // ---- the notes' leaves and labels (H_1, H_6, C_11) ----

    function test_leafRows() public view {
        if (!PqzSet.HAS_POOL) return;
        string memory j = vm.readFile(_path("notes.json"));
        uint256 n;
        for (; _has(j, _row(".notes", n)); ++n) {
            string memory k = _row(".notes", n);
            bool p2 = _p2(j, k);
            uint256[6] memory pi = _w6(j, string.concat(k, ".pi"));
            uint256[8] memory label = _w8(j, string.concat(k, ".label"));
            uint256[8] memory p = _w8(j, string.concat(k, ".p"));
            uint256 v = vm.parseJsonUint(j, string.concat(k, ".v"));
            uint256 beta = vm.parseJsonUint(j, string.concat(k, ".beta"));
            uint256[] memory m = new uint256[](19);
            (m[0], m[1], m[2]) = (v & M32, v >> 32, beta);
            for (uint256 i; i < 8; ++i) {
                (m[3 + i], m[11 + i]) = (label[i], p[i]);
            }
            _eq8(_sponge(p2, 1, pi, m), _w8(j, string.concat(k, ".leaf")), string.concat(k, ".leaf"));
            uint256[8] memory b;
            b[0] = beta;
            _eq8(_tcompress(p2, 11, p, b, pi), _w8(j, string.concat(k, ".c")), string.concat(k, ".c"));
        }
        assertGe(n, 4, "every note");
    }

    function _label(bool p2, uint256[6] memory pi, uint256 depositNo) internal pure returns (uint256[8] memory) {
        uint256[] memory m = new uint256[](1);
        m[0] = depositNo;
        return _sponge(p2, 6, pi, m);
    }

    function test_labelRows() public view {
        if (!PqzSet.HAS_POOL) return;
        string memory d = vm.readFile(_path("derive.json"));
        uint256 n;
        for (; _has(d, _row(".labels", n)); ++n) {
            string memory k = _row(".labels", n);
            // the pool constant of the row's (chainUid, token), from the same file
            uint256[6] memory pi;
            bool found;
            for (uint256 i; _has(d, _row(".pi", i)); ++i) {
                string memory r = _row(".pi", i);
                if (
                    vm.parseJsonBytes32(d, string.concat(r, ".chainUid"))
                            == vm.parseJsonBytes32(d, string.concat(k, ".chainUid"))
                        && vm.parseJsonAddress(d, string.concat(r, ".token"))
                            == vm.parseJsonAddress(d, string.concat(k, ".token"))
                ) {
                    (pi, found) = (_w6(d, string.concat(r, ".pi")), true);
                }
            }
            assertTrue(found, k);
            _eq8(
                _label(_p2(d, k), pi, vm.parseJsonUint(d, string.concat(k, ".depositNo"))),
                _w8(d, string.concat(k, ".label")),
                k
            );
        }
        assertGe(n, 6, "every derive label");
        string memory j = vm.readFile(_path("notes.json"));
        for (uint256 i; _has(j, _row(".notes", i)); ++i) {
            string memory k = _row(".notes", i);
            _eq8(
                _label(_p2(j, k), _w6(j, string.concat(k, ".pi")), vm.parseJsonUint(j, string.concat(k, ".depositNo"))),
                _w8(j, string.concat(k, ".label")),
                k
            );
        }
    }

    // ---- PQP-0008's digest ----

    function packExt(uint256[8] memory e) external pure returns (PqzPoolDigest memory) {
        return PqzPoolDigestLib.pack(e);
    }

    function unpackExt(PqzPoolDigest memory d) external pure returns (uint256[8] memory) {
        return PqzPoolDigestLib.unpack(d);
    }

    function test_pack_isCanonical() public view {
        uint256[8] memory e = [uint256(1), 2, 3, 4, 5, 6, 7, PqzSet.Q - 1];
        PqzPoolDigest memory d = this.packExt(e);
        assertEq(d.w0, 1 << 192 | 2 << 128 | 3 << 64 | 4, "w0 = e0 << 192 | e1 << 128 | e2 << 64 | e3");
        assertEq(d.w1, 5 << 192 | 6 << 128 | 7 << 64 | (PqzSet.Q - 1), "w1 = e4 .. e7");
        _eq8(this.unpackExt(d), e, "unpack(pack(e)) = e");
        assertEq(
            PqzPoolDigestLib.nfKey(d), keccak256(abi.encode(d.w0, d.w1)), "the nullifier key: keccak256(abi.encode(nf))"
        );
    }

    function test_unpack_laneQ_reverts() public {
        for (uint256 lane; lane < 8; ++lane) {
            uint256 s = 192 - 64 * (lane % 4);
            PqzPoolDigest memory d;
            // the control: q − 1 in the lane is canonical
            if (lane < 4) d.w0 = (PqzSet.Q - 1) << s;
            else d.w1 = (PqzSet.Q - 1) << s;
            assertEq(this.unpackExt(d)[lane], PqzSet.Q - 1, "q - 1 accepted");
            if (lane < 4) d.w0 = PqzSet.Q << s;
            else d.w1 = PqzSet.Q << s;
            vm.expectRevert(PoolNotCanonical.selector);
            this.unpackExt(d);
            uint256[8] memory e;
            e[lane] = PqzSet.Q;
            vm.expectRevert(PoolNotCanonical.selector);
            this.packExt(e);
        }
    }

    function test_hashInput_laneQ_reverts() public {
        if (!PqzSet.HAS_POOL) return;
        uint256[8] memory x;
        uint256[6] memory dom;
        uint256[] memory m = new uint256[](1);
        PqzPoolHashMds.tcompress(3, x, x, dom); // the control: zero words
        x[7] = PqzSet.Q;
        vm.expectRevert(PoolNotCanonical.selector);
        PqzPoolHashMds.tcompress(3, [uint256(0), 0, 0, 0, 0, 0, 0, 0], x, dom);
        dom[5] = PqzSet.Q;
        vm.expectRevert(PoolNotCanonical.selector);
        PqzPoolHashP2.sponge(6, dom, m);
        m[0] = PqzSet.Q;
        vm.expectRevert(PoolNotCanonical.selector);
        PqzPoolHashP2.sponge(6, [uint256(0), 0, 0, 0, 0, 0], m);
        // F-1: `compress`'s `l` and `r` and `tcompress`'s `x` meet the permutation's own check, `NonCanonical()`; each
        // beside its `q - 1` control; sides 3 to 5 the same on `PqzPoolHashP2` (the re-review's F1-4)
        uint256[8] memory z;
        uint256[8] memory w;
        dom[5] = 0;
        for (uint256 side; side < 6; ++side) {
            w[3] = PqzSet.Q - 1;
            _hashSide(side, w, z, dom); // the control
            w[3] = PqzSet.Q;
            vm.expectRevert(side < 3 ? PqzPoolPermMds.NonCanonical.selector : PqzPoolPermP2.NonCanonical.selector);
            this.hashSide(side, w, z, dom);
        }
    }

    /// `compress(w, z)`, `compress(z, w)` or `tcompress(3, w, z, dom)` (side 0, 1, 2 on `PqzPoolHashMds`; 3, 4, 5 on
    /// `PqzPoolHashP2`), through an external call
    function hashSide(uint256 side, uint256[8] memory w, uint256[8] memory z, uint256[6] memory dom)
        external
        pure
        returns (uint256[8] memory)
    {
        return _hashSide(side, w, z, dom);
    }

    function _hashSide(uint256 side, uint256[8] memory w, uint256[8] memory z, uint256[6] memory dom)
        internal
        pure
        returns (uint256[8] memory)
    {
        if (side == 0) return PqzPoolHashMds.compress(w, z);
        if (side == 1) return PqzPoolHashMds.compress(z, w);
        if (side == 2) return PqzPoolHashMds.tcompress(3, w, z, dom);
        if (side == 3) return PqzPoolHashP2.compress(w, z);
        if (side == 4) return PqzPoolHashP2.compress(z, w);
        return PqzPoolHashP2.tcompress(3, w, z, dom);
    }

    function test_sponge_lengthBounds() public {
        if (!PqzSet.HAS_POOL) return;
        uint256[6] memory dom;
        PqzPoolHashMds.sponge(1, dom, new uint256[](19)); // the control
        vm.expectRevert(abi.encodeWithSignature("PoolSpongeLength(uint256)", 20));
        PqzPoolHashMds.sponge(1, dom, new uint256[](20));
        vm.expectRevert(abi.encodeWithSignature("PoolSpongeLength(uint256)", 0));
        PqzPoolHashP2.sponge(1, dom, new uint256[](0));
    }

    /// at n2816-kmax65536 (`HAS_POOL` false) every entry of both libraries refuses; at a pool set they answer
    function test_noPoolSet_reverts() public {
        uint256[8] memory x;
        uint256[6] memory dom;
        uint256[] memory m = new uint256[](1);
        if (PqzSet.HAS_POOL) {
            PqzPoolHashMds.compress(x, x);
            PqzPoolHashP2.sponge(6, dom, m);
            return;
        }
        vm.expectRevert(PoolUnsupportedSet.selector);
        PqzPoolHashMds.compress(x, x);
        vm.expectRevert(PoolUnsupportedSet.selector);
        PqzPoolHashP2.compress(x, x);
        vm.expectRevert(PoolUnsupportedSet.selector);
        PqzPoolHashMds.sponge(6, dom, m);
        vm.expectRevert(PoolUnsupportedSet.selector);
        PqzPoolHashP2.sponge(6, dom, m);
        vm.expectRevert(PoolUnsupportedSet.selector);
        PqzPoolHashMds.tcompress(3, x, x, dom);
        vm.expectRevert(PoolUnsupportedSet.selector);
        PqzPoolHashP2.tcompress(3, x, x, dom);
    }
}
