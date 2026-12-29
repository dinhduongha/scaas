// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {PqUA} from "../../src/ua/PqUA.sol";
import {Shake} from "../../src/ua/Shake.sol";
import {Falcon, FndsaVerifier} from "../../src/ua/FnDsa.sol";
import {FnHarness} from "./FnDsa.t.sol";
import {FndsaTestPrecompile, LenStandIn, PqCapProperty, TwoCallStandIn} from "../helpers/FndsaTestPrecompile.sol";

/// Answers every input with the word 1.
contract FnAlwaysOne {
    fallback(bytes calldata) external returns (bytes memory) {
        return abi.encode(uint256(1));
    }
}

/// Reverts on every input (with a 32-byte word 1, so only the call's failure refuses).
contract FnReverts {
    fallback(bytes calldata) external returns (bytes memory) {
        assembly {
            mstore(0, 1)
            revert(0, 32)
        }
    }
}

/// Answers every input with `LEN` bytes whose first word is 1 (31 bytes: `0x00…01` without its last byte).
contract FnAnswerLen {
    uint256 internal immutable LEN;

    constructor(uint256 len) {
        LEN = len;
    }

    fallback(bytes calldata) external returns (bytes memory r) {
        r = new bytes(LEN);
        if (LEN >= 32) r[31] = 0x01;
        else if (LEN > 0) r[LEN - 1] = 0x01;
    }
}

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
contract FnDsaVectorsTest is PqCapProperty {
    uint256 internal constant Q = 12289;
    /// FP-2's addresses: `FNDSA512` 0x…5caa0015, `FNDSA1024` 0x…5caa0016.
    address internal constant FN512 = address(0x5caa0015);
    address internal constant FN1024 = address(0x5caa0016);
    /// The probe gas of the vector tests: above the test precompile's cost (the Solidity path's, FP-6: it serves the vector
    /// rows only; the cap property is `test_cap_property`'s).
    uint256 internal constant VECTOR_PROBE_GAS = 30_000_000;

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
        FndsaVerifier v512 = new FndsaVerifier(PqUA.FNDSA512, address(0), "", "", 0);
        FndsaVerifier v1024 = new FndsaVerifier(PqUA.FNDSA1024, address(0), "", "", 0);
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

    // ---------------------------------------------------------------- the precompile path (FP-6, the Part U of the pool L2 plan)

    function _cand(uint256 logn) internal pure returns (address) {
        return logn == 9 ? FN512 : FN1024;
    }

    function _kindOf(uint256 logn) internal pure returns (uint16) {
        return logn == 9 ? PqUA.FNDSA512 : PqUA.FNDSA1024;
    }

    /// The probe rows of degree `logn` (FP-7: the `ua` rows marked `positive` and `twin`), their `input`s.
    function _probeRows(uint256 logn) internal view returns (bytes memory valid, bytes memory twin) {
        string memory j = _file();
        for (uint256 n; vm.keyExistsJson(j, _row("ua", n)); ++n) {
            string memory r = _row("ua", n);
            if (_logn(vm.parseJsonString(j, string.concat(r, ".kind"))) != logn) continue;
            if (!vm.keyExistsJson(j, string.concat(r, ".probe"))) continue;
            string memory p = vm.parseJsonString(j, string.concat(r, ".probe"));
            if (keccak256(bytes(p)) == keccak256("positive")) valid = vm.parseJsonBytes(j, string.concat(r, ".input"));
            if (keccak256(bytes(p)) == keccak256("twin")) twin = vm.parseJsonBytes(j, string.concat(r, ".input"));
        }
        require(valid.length != 0 && twin.length != 0, "probe rows");
    }

    function deployF(uint16 kind, address cand, bytes memory valid, bytes memory invalid, uint256 probeGas)
        external
        returns (address)
    {
        return address(new FndsaVerifier(kind, cand, valid, invalid, probeGas));
    }

    function deployF2(bytes32 salt, uint16 kind, address cand, bytes memory valid, bytes memory invalid, uint256 g)
        external
        returns (address)
    {
        return address(new FndsaVerifier{salt: salt}(kind, cand, valid, invalid, g));
    }

    /// The test precompile of degree `logn` at its candidate, and a verifier on it built with the probe rows.
    function _onPrecompile(uint256 logn) internal returns (FndsaVerifier v) {
        address cand = _cand(logn);
        vm.etch(cand, address(new FndsaTestPrecompile(logn)).code);
        (bytes memory valid, bytes memory twin) = _probeRows(logn);
        v = FndsaVerifier(this.deployF(_kindOf(logn), cand, valid, twin, VECTOR_PROBE_GAS));
        assertEq(v.PRECOMPILE(), cand, "PRECOMPILE");
    }

    /// Every `ua` and `typed` row through `FndsaVerifier` on the precompile path (the test precompile at the candidate
    /// address), its expected word; then the `typed` rows again with a stand-in that answers 1 to everything: the fixed
    /// split refuses them before any call.
    function test_ua_rows_precompile() public {
        vm.pauseGasMetering();
        string memory j = _file();
        FndsaVerifier[2] memory vs = [_onPrecompile(9), _onPrecompile(10)];
        string[2] memory sections = ["ua", "typed"];
        for (uint256 s; s < 2; ++s) {
            uint256 n;
            for (; vm.keyExistsJson(j, _row(sections[s], n)); ++n) {
                string memory r = _row(sections[s], n);
                FndsaVerifier v = vs[_logn(vm.parseJsonString(j, string.concat(r, ".kind"))) - 9];
                bool got = v.verify(
                    vm.parseJsonBytes(j, string.concat(r, ".keyData")),
                    bytes32(vm.parseJsonBytes(j, string.concat(r, ".msg"))),
                    vm.parseJsonBytes(j, string.concat(r, ".sig"))
                );
                assertEq(
                    got,
                    vm.parseJsonUint(j, string.concat(r, ".expect")) == 1,
                    vm.parseJsonString(j, string.concat(r, ".id"))
                );
            }
            assertGt(n, 0, sections[s]);
        }
        vm.etch(FN512, address(new FnAlwaysOne()).code);
        vm.etch(FN1024, address(new FnAlwaysOne()).code);
        uint256 t;
        for (; vm.keyExistsJson(j, _row("typed", t)); ++t) {
            string memory r = _row("typed", t);
            FndsaVerifier v = vs[_logn(vm.parseJsonString(j, string.concat(r, ".kind"))) - 9];
            assertFalse(
                v.verify(
                    vm.parseJsonBytes(j, string.concat(r, ".keyData")),
                    bytes32(vm.parseJsonBytes(j, string.concat(r, ".msg"))),
                    vm.parseJsonBytes(j, string.concat(r, ".sig"))
                ),
                string.concat("fixed split before the call: ", vm.parseJsonString(j, string.concat(r, ".id")))
            );
        }
    }

    /// The probe passes on the probe rows; the twin in place of the positive (and the positive in place of the twin) fails
    /// it: the creation reverts `UAFndsaProbeFailed(candidate)`.
    function test_probe_passes_and_fails() public {
        vm.pauseGasMetering();
        for (uint256 logn = 9; logn <= 10; ++logn) {
            _onPrecompile(logn);
            address cand = _cand(logn);
            (bytes memory valid, bytes memory twin) = _probeRows(logn);
            vm.expectRevert(abi.encodeWithSelector(FndsaVerifier.UAFndsaProbeFailed.selector, cand));
            this.deployF(_kindOf(logn), cand, twin, twin, VECTOR_PROBE_GAS);
            vm.expectRevert(abi.encodeWithSelector(FndsaVerifier.UAFndsaProbeFailed.selector, cand));
            this.deployF(_kindOf(logn), cand, valid, valid, VECTOR_PROBE_GAS);
        }
    }

    /// A probe row one byte short or long, each probe in turn: the creation reverts `UAFndsaProbeLength`, by name, never a
    /// turn to Solidity.
    function test_wrong_probe_length_reverts() public {
        vm.pauseGasMetering();
        for (uint256 logn = 9; logn <= 10; ++logn) {
            _onPrecompile(logn);
            (bytes memory valid, bytes memory twin) = _probeRows(logn);
            uint256 want = valid.length;
            bytes[2] memory odd = [_cut(valid, want - 1), bytes.concat(valid, hex"00")];
            bytes[2] memory oddT = [_cut(twin, want - 1), bytes.concat(twin, hex"00")];
            for (uint256 k; k < 2; ++k) {
                vm.expectRevert(
                    abi.encodeWithSelector(FndsaVerifier.UAFndsaProbeLength.selector, odd[k].length, want, want)
                );
                this.deployF(_kindOf(logn), _cand(logn), odd[k], twin, VECTOR_PROBE_GAS);
                vm.expectRevert(
                    abi.encodeWithSelector(FndsaVerifier.UAFndsaProbeLength.selector, want, oddT[k].length, want)
                );
                this.deployF(_kindOf(logn), _cand(logn), valid, oddT[k], VECTOR_PROBE_GAS);
            }
        }
    }

    /// The precompile path answers the precompile's word: one call to the candidate with `keyData ‖ sig ‖ ua_msg`.
    function test_precompile_path_word() public {
        vm.pauseGasMetering();
        for (uint256 logn = 9; logn <= 10; ++logn) {
            FndsaVerifier v = _onPrecompile(logn);
            (bytes memory valid,) = _probeRows(logn);
            (uint256 pk, uint256 sl) = logn == 9 ? (uint256(897), uint256(666)) : (1793, 1280);
            bytes memory key = _cut(valid, pk);
            bytes memory sig = _slice(valid, pk, sl);
            bytes32 m = bytes32(_slice(valid, pk + sl, 32));
            vm.expectCall(_cand(logn), valid, 2); // verify and verifyPop
            assertTrue(v.verify(key, m, sig), "the word 1");
            assertTrue(v.verifyPop(key, m, sig), "verifyPop: the word 1");
            assertFalse(v.verify(key, ~m, sig), "the word 0");
        }
    }

    /// A reverting stand-in, and answers of 31 and 64 bytes (the first word 1): false, never true.
    function test_precompile_answer_reverting_or_wrong_length_is_false() public {
        vm.pauseGasMetering();
        for (uint256 logn = 9; logn <= 10; ++logn) {
            FndsaVerifier v = _onPrecompile(logn);
            (bytes memory valid,) = _probeRows(logn);
            (uint256 pk, uint256 sl) = logn == 9 ? (uint256(897), uint256(666)) : (1793, 1280);
            bytes memory key = _cut(valid, pk);
            bytes memory sig = _slice(valid, pk, sl);
            bytes32 m = bytes32(_slice(valid, pk + sl, 32));
            assertTrue(v.verify(key, m, sig), "control: the test precompile");
            vm.etch(_cand(logn), address(new FnAnswerLen(32)).code);
            assertTrue(v.verify(key, m, sig), "control: 32 bytes, the word 1");
            vm.etch(_cand(logn), address(new FnReverts()).code);
            assertFalse(v.verify(key, m, sig), "reverting");
            vm.etch(_cand(logn), address(new FnAnswerLen(31)).code);
            assertFalse(v.verify(key, m, sig), "31 bytes");
            vm.etch(_cand(logn), address(new FnAnswerLen(64)).code);
            assertFalse(v.verify(key, m, sig), "64 bytes");
        }
    }

    /// A creation at a CREATE2 address reverts while no backend answers (no code at the candidate: before the
    /// precompile's activation), the address stays free, and the same address deploys once the stand-in is there.
    function test_failed_probe_reverts_then_deploys_after_activation() public {
        vm.pauseGasMetering();
        bytes32 salt = keccak256("fndsa activation");
        for (uint256 logn = 9; logn <= 10; ++logn) {
            address cand = _cand(logn);
            (bytes memory valid, bytes memory twin) = _probeRows(logn);
            uint16 kind = _kindOf(logn);
            bytes memory init = abi.encodePacked(
                type(FndsaVerifier).creationCode, abi.encode(kind, cand, valid, twin, VECTOR_PROBE_GAS)
            );
            address addr = vm.computeCreate2Address(salt, keccak256(init), address(this));
            vm.etch(cand, "");
            vm.expectRevert(abi.encodeWithSelector(FndsaVerifier.UAFndsaProbeFailed.selector, cand));
            this.deployF2(salt, kind, cand, valid, twin, VECTOR_PROBE_GAS);
            assertEq(addr.code.length, 0, "the address stays free");
            vm.etch(cand, address(new FndsaTestPrecompile(logn)).code);
            assertEq(this.deployF2(salt, kind, cand, valid, twin, VECTOR_PROBE_GAS), addr, "the same address");
            assertEq(FndsaVerifier(addr).PRECOMPILE(), cand);
        }
    }

    /// A zero candidate builds the Solidity verifier only with empty probes and a zero probe gas.
    function test_zero_candidate_needs_empty_probes_and_zero_gas() public {
        vm.pauseGasMetering();
        for (uint256 logn = 9; logn <= 10; ++logn) {
            (bytes memory valid, bytes memory twin) = _probeRows(logn);
            uint16 kind = _kindOf(logn);
            assertEq(FndsaVerifier(this.deployF(kind, address(0), "", "", 0)).PRECOMPILE(), address(0), "control");
            vm.expectRevert(FndsaVerifier.UAFndsaProbeArgs.selector);
            this.deployF(kind, address(0), valid, "", 0);
            vm.expectRevert(FndsaVerifier.UAFndsaProbeArgs.selector);
            this.deployF(kind, address(0), "", twin, 0);
            vm.expectRevert(FndsaVerifier.UAFndsaProbeArgs.selector);
            this.deployF(kind, address(0), "", "", 1);
        }
    }

    /// FP-6's cap property at the cap `DeployBase` installs per Falcon kind (`CAP_FNDSA512` 2,500,000, `CAP_FNDSA1024`
    /// 5,250,000), the metered backend at the boundary (`PqCapProperty`).
    function test_cap_property() public {
        // metered: the backend reads gasleft() (no pauseGasMetering)
        uint256[2] memory caps = [uint256(2_500_000), 5_250_000];
        for (uint256 logn = 9; logn <= 10; ++logn) {
            (bytes memory valid,) = _probeRows(logn);
            (uint256 pk, uint256 sl) = logn == 9 ? (uint256(897), uint256(666)) : (1793, 1280);
            bytes32 m = bytes32(_slice(valid, pk + sl, 32));
            _capProperty(
                CapCase(
                    _kindOf(logn),
                    caps[logn - 9],
                    _cand(logn),
                    type(FndsaVerifier).creationCode,
                    FndsaVerifier.UAFndsaProbeFailed.selector,
                    _cut(valid, pk),
                    _slice(valid, pk, sl),
                    m,
                    m
                )
            );
        }
    }

    /// pq-kind-path KP-10 (plan Task 12): the probe tests at a declared address that is not the degree's `0x…5caa` one,
    /// at the probe gas of the degree's cap: no code, an answer of 64 bytes (first word 1) and a stand-in of another call
    /// form make the creation revert `UAFndsaProbeFailed`; the word 1 deploys bound to that address; a probe row one byte
    /// short reverts `UAFndsaProbeLength`; the cap property there.
    function test_kp10_probe_at_declared_address() public {
        uint256[2] memory caps = [uint256(2_500_000), 5_250_000];
        bytes4 failed = FndsaVerifier.UAFndsaProbeFailed.selector;
        for (uint256 logn = 9; logn <= 10; ++logn) {
            address pc = address(uint160(0x0b0f5100 + logn));
            (bytes memory valid, bytes memory twin) = _probeRows(logn);
            uint16 kind = _kindOf(logn);
            uint256 g = PqUA.probeGas(kind, caps[logn - 9]);
            vm.etch(pc, "");
            vm.expectRevert(abi.encodeWithSelector(failed, pc));
            this.deployF(kind, pc, valid, twin, g);
            vm.etch(pc, address(new LenStandIn(keccak256(valid), 64)).code);
            vm.expectRevert(abi.encodeWithSelector(failed, pc));
            this.deployF(kind, pc, valid, twin, g);
            vm.etch(pc, address(new TwoCallStandIn(valid.length)).code);
            vm.expectRevert(abi.encodeWithSelector(failed, pc));
            this.deployF(kind, pc, valid, twin, g);
            vm.etch(pc, address(new LenStandIn(keccak256(valid), 32)).code);
            assertEq(FndsaVerifier(this.deployF(kind, pc, valid, twin, g)).PRECOMPILE(), pc, "control: the word 1");
            uint256 n = valid.length;
            vm.expectRevert(abi.encodeWithSelector(FndsaVerifier.UAFndsaProbeLength.selector, n - 1, n, n));
            this.deployF(kind, pc, _cut(valid, n - 1), twin, g);
            vm.etch(pc, "");
            (uint256 pk, uint256 sl) = logn == 9 ? (uint256(897), uint256(666)) : (1793, 1280);
            bytes32 m = bytes32(_slice(valid, pk + sl, 32));
            _capProperty(
                CapCase(
                    kind,
                    caps[logn - 9],
                    pc,
                    type(FndsaVerifier).creationCode,
                    failed,
                    _cut(valid, pk),
                    _slice(valid, pk, sl),
                    m,
                    m
                )
            );
        }
    }

    function _cut(bytes memory b, uint256 n) internal pure returns (bytes memory) {
        return _slice(b, 0, n);
    }

    function _slice(bytes memory b, uint256 o, uint256 n) internal pure returns (bytes memory r) {
        r = new bytes(n);
        for (uint256 i; i < n; ++i) {
            r[i] = b[o + i];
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
