// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {PqUA} from "../../src/ua/PqUA.sol";
import {Shake} from "../../src/ua/Shake.sol";
import {Falcon, FndsaVerifier} from "../../src/ua/FnDsa.sol";
import {FnHarness} from "./FnDsa.t.sol";

/// The raw `wire` form over `Falcon.verify` (fndsa-precompile spec FP-7): a frame shorter than `PK + SIG` is 0 before any
/// slicing; every complete frame passes its three fields at the fixed lengths. Test code only (controller call 9).
contract FnDsaWire {
    function verify(uint256 logn, bytes calldata input) external view returns (bool) {
        (uint256 pk, uint256 sig) = logn == 9 ? (897, Falcon.SIG_LEN_512) : (1793, Falcon.SIG_LEN_1024);
        if (input.length < pk + sig) return false;
        Shake.reserve();
        return Falcon.verify(logn, input[:pk], input[pk + sig:], input[pk:pk + sig]);
    }
}

/// smartcontracts/vectors/fndsa/verify.json, the Falcon vector file (FP-7; the Merkle hash plan's Task 7a, controller
/// call 9): every `wire` row through the adapter over `Falcon.verify`, every `ua` and `typed` row through today's
/// `FndsaVerifier`, and the norm step of `FnDsa.sol` at the bound and bound + 1 per degree on keys built here. UNAUDITED.
contract FnDsaVectorsTest is Test {
    uint256 internal constant Q = 12289;

    function _file() internal view returns (string memory) {
        return vm.readFile("../vectors/fndsa/verify.json");
    }

    function _row(string memory section, uint256 i) internal pure returns (string memory) {
        return string.concat(".", section, "[", vm.toString(i), "]");
    }

    function _logn(string memory kind) internal pure returns (uint256) {
        bytes32 k = keccak256(bytes(kind));
        if (k == keccak256("fndsa512")) return 9;
        if (k == keccak256("fndsa1024")) return 10;
        revert("kind");
    }

    function test_wire_rows() public {
        vm.pauseGasMetering();
        string memory j = _file();
        FnDsaWire w = new FnDsaWire();
        uint256 n;
        uint256 ones;
        string memory wrong; // every row whose word differs, by id
        for (; vm.keyExistsJson(j, _row("wire", n)); ++n) {
            string memory r = _row("wire", n);
            uint256 logn = _logn(vm.parseJsonString(j, string.concat(r, ".kind")));
            bool want = vm.parseJsonUint(j, string.concat(r, ".expect")) == 1;
            bool got = w.verify(logn, vm.parseJsonBytes(j, string.concat(r, ".input")));
            if (got != want) wrong = string.concat(wrong, " ", vm.parseJsonString(j, string.concat(r, ".id")));
            if (want) ++ones;
        }
        assertEq(wrong, "", "wire rows whose word differs");
        assertGt(ones, 0, "no accepted row");
        assertGt(n - ones, 0, "no refused row");
    }

    function test_ua_rows_solidity() public {
        vm.pauseGasMetering();
        string memory j = _file();
        FndsaVerifier v512 = new FndsaVerifier(PqUA.FNDSA512);
        FndsaVerifier v1024 = new FndsaVerifier(PqUA.FNDSA1024);
        string[2] memory sections = ["ua", "typed"];
        for (uint256 s; s < 2; ++s) {
            uint256 n;
            for (; vm.keyExistsJson(j, _row(sections[s], n)); ++n) {
                string memory r = _row(sections[s], n);
                FndsaVerifier v = _logn(vm.parseJsonString(j, string.concat(r, ".kind"))) == 9 ? v512 : v1024;
                bool got = v.verify(
                    vm.parseJsonBytes(j, string.concat(r, ".keyData")),
                    bytes32(vm.parseJsonBytes(j, string.concat(r, ".msg"))),
                    vm.parseJsonBytes(j, string.concat(r, ".sig"))
                );
                bool want = vm.parseJsonUint(j, string.concat(r, ".expect")) == 1;
                assertEq(got, want, vm.parseJsonString(j, string.concat(r, ".id")));
            }
            assertGt(n, 0, sections[s]);
        }
    }

    /// FnDsa.sol's norm step at `⌊β²⌋` (accepted) and `⌊β²⌋ + 1` (refused), per degree, on a key built here, apart from
    /// the generator: `s2 = 1`, `s1` centred with `‖s1‖² = T − 1`, `h = c − s1 mod q`; only the norm differs between the two
    function test_norm_predicate() public {
        vm.pauseGasMetering();
        FnHarness sh = new FnHarness(9);
        uint256[2] memory logns = [uint256(9), 10];
        uint256[2] memory bounds = [Falcon.BOUND_512, Falcon.BOUND_1024];
        for (uint256 d; d < 2; ++d) {
            FnHarness h = new FnHarness(logns[d]);
            bytes memory salt = abi.encodePacked(keccak256("fndsa norm salt"), bytes8(keccak256("fndsa norm salt 2")));
            bytes memory m = abi.encodePacked(keccak256(abi.encodePacked("fndsa norm msg", d)));
            uint256[] memory c = _hashToPoint(sh, salt, m, 1 << logns[d]);
            for (uint256 over; over < 2; ++over) {
                (bytes memory pk, bytes memory sig) = _key(logns[d], salt, c, bounds[d] - 1 + over);
                assertEq(h.verify(pk, m, sig), over == 0, over == 0 ? "bound" : "bound + 1");
            }
        }
    }

    /// `c = HashToPoint(salt ‖ msg)` through the test's SHAKE256 (`FnHarness.shake`)
    function _hashToPoint(FnHarness sh, bytes memory salt, bytes memory m, uint256 n)
        internal
        view
        returns (uint256[] memory c)
    {
        bytes memory s = sh.shake(136, bytes.concat(salt, m), 4 * n);
        c = new uint256[](n);
        uint256 k;
        for (uint256 i; k < n; i += 2) {
            uint256 t = (uint256(uint8(s[i])) << 8) | uint8(s[i + 1]);
            if (t < 61445) c[k++] = t % Q;
        }
    }

    /// pk `logn ‖ h` and the padded signature `0x30 + logn ‖ salt ‖ comp(s2 = 1)` for `‖s1‖² = t1` (greedy, `|s1_i| ≤ 6000`)
    function _key(uint256 logn, bytes memory salt, uint256[] memory c, uint256 t1)
        internal
        pure
        returns (bytes memory pk, bytes memory sig)
    {
        uint256 n = c.length;
        pk = new bytes(1 + 14 * n / 8);
        pk[0] = bytes1(uint8(logn));
        uint256 r = t1;
        for (uint256 i; i < n; ++i) {
            uint256 a;
            if (r > 0) {
                a = _isqrt(r);
                if (a > 6000) a = 6000;
                r -= a * a;
            }
            // s1_i = ±a, h_i = c_i − s1_i mod q
            uint256 hi = i % 2 == 0 ? (c[i] + Q - a) % Q : (c[i] + a) % Q;
            _setBits(pk, 8 + 14 * i, 14, hi);
        }
        assertEq(r, 0, "s1");
        sig = new bytes(logn == 9 ? Falcon.SIG_LEN_512 : Falcon.SIG_LEN_1024);
        sig[0] = bytes1(uint8(0x30 + logn));
        for (uint256 i; i < 40; ++i) {
            sig[1 + i] = salt[i];
        }
        // s2 = 1: coefficient 0 is 0b0_0000001 then stop bit; each other one 0b0_0000000 then stop bit
        uint256 p = 41 * 8;
        for (uint256 i; i < n; ++i) {
            _setBits(sig, p, 9, i == 0 ? 3 : 1);
            p += 9;
        }
    }

    function _isqrt(uint256 x) internal pure returns (uint256 y) {
        y = x;
        uint256 z = (x + 1) / 2;
        while (z < y) (y, z) = (z, (x / z + z) / 2);
    }

    function _setBits(bytes memory b, uint256 p, uint256 n, uint256 v) internal pure {
        for (uint256 i; i < n; ++i) {
            uint256 bit = p + i;
            uint8 mask = uint8(128 >> (bit % 8));
            uint8 cur = uint8(b[bit / 8]) & ~mask;
            b[bit / 8] = bytes1((v >> (n - 1 - i)) & 1 == 1 ? cur | mask : cur);
        }
    }
}
