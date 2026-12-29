// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {console2} from "forge-std/Test.sol";
import {UARegistry} from "../../src/ua/UARegistry.sol";
import {MemberKeysBase, MemberKeysHarness} from "./UAMemberKeysBase.sol";

/// The gas of the list of member keys (spec 2026-12-13-fndsa-multi-l01 §7; CTR-UA-0077; plan Task 21), under the repository's
/// `isolate`: each measured call is its own transaction, accounts and slots cold, `vm.lastCallGas()` its regular gas (the
/// 21,000, the calldata or its EIP-7976 floor, the execution) and its EIP-8037 state gas apart. What is not measured here: the
/// precompile call and a whole L2 transaction (forge has no `FNDSA_MULTI`; the harness's entry stands where L2's will).
/// - A membership change by layout, the records local (the list in generation 1) and at the deepest line (the list in generation
///   16, the records in generation 1): regular, state, their sum; the state gas equals `Σ (121 + 20·n_p) · 1,530` over the pages
///   touched plus 97,920 a slot written for the first time (asserted); the regular gas pinned.
/// - A call of each layout given one gas less than it was measured to need reverts whole (every page address, the length, no
///   account created); the one-entry replacement in a full page is the floor of a split.
/// - One use, the list's part: the copy of the keys for the full bitmap at N = 512 and N = 1,024, above the memory expansion of
///   the input (expanded first, reported beside it), and the read of the pages.
/// - The walk a member: deepest less local, cold (one member) and with the line's addresses warm (the second member).
/// - Opt-in (`MEMBER_KEYS_FIT=1`; CI: contract-evm-pins): per layout and depth the largest call whose regular gas fits 2^24 and the largest whose regular
///   plus state gas fits 12 M (an example block limit, not a rule).
/// UNAUDITED.
contract UAMemberKeysGasTest is MemberKeysBase {
    uint256 internal constant CAP = 1 << 24;
    uint256 internal constant BLOCK = 12_000_000;
    uint256 internal constant SLOT = 97_920; // EIP-8037: 64 B a slot written for the first time
    uint256 internal constant PAGE_FULL = (121 + 20 * 128) * 1530; // 4,101,930
    uint256 internal constant SPARE = 1024; // u[1024 ..] are members never in the list

    MemberKeysHarness internal h;
    UARegistry internal g1;
    bytes32[] internal u;
    uint256 internal depth;

    function _fixture(uint256 d, uint256 members) internal {
        vm.pauseGasMetering();
        depth = d;
        (h, g1) = _line(d);
        u = _members(g1, 1, members);
        vm.resumeGasMetering();
    }

    /// Joins the members 0 .. n − 1 at their own index, a page a call (not measured).
    function _build(uint256 n) internal {
        _build(0, n);
    }

    /// Joins the members `start` .. n − 1 at their own index, a page a call (not measured).
    function _build(uint256 start, uint256 n) internal {
        vm.pauseGasMetering();
        for (uint256 from = start; from < n; from += 128) {
            uint256 k = n - from < 128 ? n - from : 128;
            h.listJoin(G, _idx(from, k), _slice(u, from, k));
        }
        vm.resumeGasMetering();
    }

    function _joinCd(uint16[] memory x) internal view returns (bytes memory) {
        bytes32[] memory a = new bytes32[](x.length);
        for (uint256 i; i < x.length; ++i) {
            a[i] = u[x[i]];
        }
        return abi.encodeCall(MemberKeysHarness.listJoin, (G, x, a));
    }

    /// Replacements by spare members, `SPARE + j` for entry `j`.
    function _replaceCd(uint16[] memory x) internal view returns (bytes memory) {
        bytes32[] memory a = new bytes32[](x.length);
        for (uint256 i; i < x.length; ++i) {
            a[i] = u[SPARE + i];
        }
        return abi.encodeCall(MemberKeysHarness.listReplace, (G, x, a));
    }

    /// Replacements within the list: entry `x[j]` takes the key of `x[j + 1]` (a rotation; each key once after the call).
    function _rotateCd(uint16[] memory x) internal view returns (bytes memory) {
        bytes32[] memory a = new bytes32[](x.length);
        for (uint256 i; i < x.length; ++i) {
            a[i] = u[x[(i + 1) % x.length]];
        }
        return abi.encodeCall(MemberKeysHarness.listReplace, (G, x, a));
    }

    function _leaveCd(uint16[] memory x) internal pure returns (bytes memory) {
        return abi.encodeCall(MemberKeysHarness.listLeave, (G, x));
    }

    function _scattered(uint256 pages) internal pure returns (uint16[] memory x) {
        x = new uint16[](pages);
        for (uint256 p; p < pages; ++p) {
            x[p] = uint16(128 * p);
        }
    }

    /// One isolated call: ok, its regular gas and its state gas.
    function _run(bytes memory cd, uint256 gas) internal returns (bool ok, uint256 reg, uint256 st) {
        (ok,) = address(h).call{gas: gas}(cd);
        Vm.Gas memory g = vm.lastCallGas();
        (reg, st) = (g.gasTotalUsed, uint256(int256(g.gasStateUsed)));
    }

    /// Measures `cd` on the state as it is (then restored) and checks its state gas against the formula. `need`, the least gas
    /// limit the call settles with (found by bisection below `reg + st`): one gas less reverts whole, nothing written.
    function _layout(string memory name, bytes memory cd, uint256 stateWant)
        internal
        returns (uint256 reg, uint256 st)
    {
        uint256 snap = vm.snapshotState();
        bool ok;
        (ok, reg, st) = _run(cd, 1 << 32);
        assertTrue(ok, name);
        assertEq(st, stateWant, string.concat(name, ": the state gas by the formula"));
        vm.revertToState(snap);
        uint256 need = _need(cd, reg + st);
        bytes32 before = _state(h);
        (ok,,) = _run(cd, need - 1);
        assertFalse(ok, string.concat(name, ": one gas less than it needs does not fit"));
        assertEq(_state(h), before, string.concat(name, ": and writes nothing"));
        vm.revertToState(snap);
        (ok,,) = _run(cd, need); // the control
        assertTrue(ok, string.concat(name, ": what it needs fits"));
        vm.revertToState(snap);
        console2.log(string.concat(name, " | depth ", vm.toString(depth), " | regular, state, sum, need"));
        console2.log(reg, st, reg + st, need);
    }

    /// The least gas limit `cd` settles with, between 90 % and 110 % of `sum` (its regular plus state gas), from the state as it is
    /// (restored after each try). Not `sum` itself: the 63/64 a frame keeps back and the state gas a frame must hold before a write
    /// move it either way.
    function _need(bytes memory cd, uint256 sum) internal returns (uint256 hi) {
        uint256 snap = vm.snapshotState();
        (uint256 lo, bool ok) = (sum * 9 / 10, false);
        hi = sum * 11 / 10;
        (ok,) = address(h).call{gas: lo}(cd);
        vm.revertToState(snap);
        require(!ok, "90 % settles");
        (ok,) = address(h).call{gas: hi}(cd);
        vm.revertToState(snap);
        require(ok, "110 % does not settle");
        while (lo + 1 < hi) {
            uint256 mid = (lo + hi) / 2;
            (ok,) = address(h).call{gas: mid}(cd);
            vm.revertToState(snap);
            if (ok) hi = mid;
            else lo = mid;
        }
    }

    function _page(uint256 n) internal pure returns (uint256) {
        return (121 + 20 * n) * 1530;
    }

    /// Every layout of the plan at one depth; returns the regular gas in layout order.
    function _layouts() internal returns (uint256[] memory r) {
        r = new uint256[](18);
        uint256 k;
        uint256 snap0 = vm.snapshotState();
        // contiguous: one join into a list of 8
        _build(7);
        (r[k++],) = _layout("join 1 into a list of 8", _joinCd(_one(7)), _page(8));
        vm.revertToState(snap0);
        // 128 joins into one page: the pointer slot and the length fresh; the pointer fresh; neither
        (r[k++],) = _layout("join 128, page and length fresh", _joinCd(_idx(0, 128)), PAGE_FULL + 2 * SLOT);
        _build(128);
        (r[k++],) = _layout("join 128, page fresh", _joinCd(_idx(128, 128)), PAGE_FULL + SLOT);
        vm.pauseGasMetering();
        h.listLeave(G, _idx(0, 128));
        vm.resumeGasMetering();
        (r[k++],) = _layout("join 128, page not fresh", _joinCd(_idx(0, 128)), PAGE_FULL);
        vm.revertToState(snap0);
        // a full list of 1,024 in eight calls, each measured
        for (uint256 c; c < 8; ++c) {
            (r[k++],) = _layout(
                string.concat("build 1,024, call ", vm.toString(c + 1)),
                _joinCd(_idx(128 * c, 128)),
                PAGE_FULL + SLOT * (c == 0 ? 2 : 1)
            );
            _build(128 * c, 128 * (c + 1));
        }
        // in the full list
        (r[k++],) = _layout("leave 2 in one page", _leaveCd(_two(5, 6)), PAGE_FULL);
        (r[k++],) = _layout("replace 1", _replaceCd(_one(5)), PAGE_FULL);
        (r[k++],) = _layout("replace 3 in one page", _replaceCd(_idx(5, 3)), PAGE_FULL);
        uint16[] memory three = new uint16[](3);
        (three[0], three[1], three[2]) = (0, 128, 256);
        (r[k++],) = _layout("replace 3 at 0, 128, 256", _replaceCd(three), 3 * PAGE_FULL);
        (r[k++],) = _layout("replace 8, one a page", _replaceCd(_scattered(8)), 8 * PAGE_FULL);
        (r[k++],) = _layout("replace 2 across a page boundary", _replaceCd(_two(127, 128)), 2 * PAGE_FULL);
        // a join into the full list is refused: every index is taken
        (bool ok,,) = _run(_joinCd(_one(5)), 1 << 32);
        assertFalse(ok, "a join into a full list");
        vm.revertToState(snap0);
    }

    // Pinned regular gas, layout order of `_layouts` (Foundry 1.9.0, Amsterdam, isolate), local then the deepest line.
    // CTR-UA-0078 (four more selectors on the registry's face move its dispatch): local -22 or +23 a row, the walk a member cold
    // 142,370 -> 141,402, warm 95,166 -> 94,220.
    function _pinsLocal() internal pure returns (uint256[18] memory) {
        return [
            uint256(73_760),
            694_207,
            765_132,
            661_557,
            694_207,
            765_132,
            837_013,
            907_514,
            977_799,
            1_048_312,
            1_118_729,
            1_189_002,
            57_768,
            618_896,
            627_302,
            678_799,
            829_812,
            648_797
        ];
    }

    function _pinsDeep() internal pure returns (uint256[18] memory) {
        return [
            uint256(215_162),
            12_809_699,
            12_881_111,
            12_777_049,
            12_809_699,
            12_881_111,
            12_952_992,
            13_023_493,
            13_093_778,
            13_164_291,
            13_234_708,
            13_304_981,
            57_768,
            760_305,
            957_170,
            1_008_714,
            1_631_243,
            884_451
        ];
    }

    function test_layouts_local() public {
        _fixture(1, SPARE + 8);
        uint256[] memory r = _layouts();
        _pinned(r, _pinsLocal());
    }

    function test_layouts_deepest() public {
        _fixture(16, SPARE + 8);
        uint256[] memory r = _layouts();
        _pinned(r, _pinsDeep());
    }

    function _pinned(uint256[] memory r, uint256[18] memory pin) internal {
        bool moved;
        for (uint256 i; i < r.length; ++i) {
            if (r[i] == pin[i]) continue;
            console2.log("regular gas pin moved", i, pin[i], r[i]);
            moved = true;
        }
        assertFalse(moved, "a regular gas pin moved (old, new above)");
    }

    /// The walk a member, the deepest line less local: one join into a list of 7 (the line cold), then of two (the second
    /// member's walk with the line's addresses warm).
    function test_walk() public {
        uint256[2][2] memory g; // [depth][members]
        uint256[2] memory depths = [uint256(1), 16];
        for (uint256 d; d < 2; ++d) {
            _fixture(depths[d], 9);
            _build(7);
            (g[d][0],) = _layout("walk: join 1", _joinCd(_one(7)), _page(8));
            (g[d][1],) = _layout("walk: join 2", _joinCd(_two(7, 8)), _page(9));
        }
        uint256 cold = g[1][0] - g[0][0];
        uint256 warm = (g[1][1] - g[1][0]) - (g[0][1] - g[0][0]);
        console2.log("the walk a member, generation 16 to 1: cold, warm", cold, warm);
        assertEq(cold, 141_402, "pinned: the walk, cold");
        assertEq(warm, 94_220, "pinned: the walk, the line warm");
    }

    /// One use, the list's part: the copy of the keys at N = 512 and N = 1,024 (the full bitmap), the input's memory expanded
    /// before the measured span.
    function test_use() public {
        _fixture(1, 1024);
        _build(1024);
        uint256[2] memory ns = [uint256(512), 1024];
        uint256[2] memory pinExpansion = [uint256(625_756), 2_113_887];
        uint256[2] memory pinCopy = [uint256(1_773_207), 3_542_775];
        for (uint256 i; i < 2; ++i) {
            (, uint256 expansion, uint256 copy, uint256 count) = h.listInput(G, _full(ns[i]), _hi(ns[i]));
            assertEq(count, ns[i]);
            assertEq(expansion, pinExpansion[i], "pinned: the input's memory expansion");
            assertEq(copy, pinCopy[i], "pinned: the copy of the keys and the read of the pages");
            console2.log("use N, input bytes", ns[i], _hi(ns[i]));
            console2.log("  memory expansion of the input, the copy and the pages", expansion, copy);
        }
    }

    // ----- opt-in: the largest call of each layout that fits -----

    /// The call data of layout `kind` at size `k` (entries, or pages for the scattered ones): 0 contiguous joins from index 0 into
    /// an empty list; 1 joins at 0, 128, … into an empty list; 2 contiguous replacements (a rotation) in a full list; 3 the same one
    /// a page; 4 contiguous leaves in a full list; 5 leaves one a page.
    function _cdFor(uint256 kind, uint256 k) internal view returns (bytes memory) {
        if (kind == 0) return _joinCd(_idx(0, k));
        if (kind == 1) return _joinCd(_scattered(k));
        if (kind == 2) return _rotateCd(_idx(0, k));
        if (kind == 3) return _rotateCd(_scattered(k));
        if (kind == 4) return _leaveCd(_idx(0, k));
        return _leaveCd(_scattered(k));
    }

    /// Whether the call of layout `kind` at size `k` fits: its regular gas under 2^24, or (`sum`) the block: its regular plus
    /// state gas under 12 M and the call settling with 12 M as its gas limit (review CX-6: the sum alone is the accounting,
    /// and a call can need more than its sum).
    function _fits(uint256 kind, uint256 k, bool sum) internal returns (bool ok, uint256 reg, uint256 st) {
        uint256 snap = vm.snapshotState();
        (ok, reg, st) = _run(_cdFor(kind, k), 1 << 32);
        vm.revertToState(snap);
        require(ok, "the call settles");
        if (!sum) return (reg <= CAP, reg, st);
        if (reg + st > BLOCK) return (false, reg, st);
        (ok,,) = _run(_cdFor(kind, k), BLOCK);
        vm.revertToState(snap);
    }

    /// The largest size in [lo, hi] that fits (0 when `lo` does not), by bisection.
    function _largest(uint256 kind, uint256 lo, uint256 hi, bool sum) internal returns (uint256) {
        (bool ok,,) = _fits(kind, lo, sum);
        if (!ok) return 0;
        (ok,,) = _fits(kind, hi, sum);
        if (ok) return hi;
        while (lo + 1 < hi) {
            uint256 mid = (lo + hi) / 2;
            (ok,,) = _fits(kind, mid, sum);
            if (ok) lo = mid;
            else hi = mid;
        }
        return lo;
    }

    function _report(uint256 kind, uint256 lo, uint256 hi) internal {
        string[6] memory names = [
            "contiguous joins into an empty list",
            "joins one a page into an empty list",
            "contiguous replacements in a full list",
            "replacements one a page in a full list",
            "contiguous leaves in a full list",
            "leaves one a page in a full list"
        ];
        bool scattered = kind % 2 == 1;
        for (uint256 r; r < 2; ++r) {
            uint256 k = _largest(kind, lo, hi, r == 1);
            (, uint256 reg, uint256 st) = k == 0 ? (false, 0, 0) : _fits(kind, k, r == 1);
            uint256 pages = k == 0 ? 0 : scattered ? k : (k + 127) / 128;
            console2.log(
                string.concat(
                    names[kind],
                    " | depth ",
                    vm.toString(depth),
                    r == 0 ? " | regular <= 2^24" : " | regular + state <= 12 M"
                )
            );
            console2.log("  pages, entries, regular, state", pages, scattered ? k : k, reg);
            console2.log("  state, sum", st, reg + st);
        }
    }

    function _fitAt(uint256 d) internal {
        _fixture(d, SPARE);
        _report(0, 1, 1024);
        _report(1, 1, 8);
        _build(1024);
        _report(2, 2, 1024);
        _report(3, 2, 8);
        if (d == 1) {
            _report(4, 1, 1024);
            _report(5, 1, 8);
        }
    }

    /// The largest contiguous join at the deepest line that fits a 12 M block, executed with 12 M as its gas limit (review
    /// CX-6): 87 joins settle and write their page; 88, whose regular plus state gas is still below 12 M, do not settle, and
    /// write nothing.
    function test_fit_deepestJoins_atTheBlock() public {
        _fixture(16, 88);
        (bool ok, uint256 reg, uint256 st) = _fits(0, 88, true);
        assertLt(reg + st, BLOCK, "88 joins: the sum below 12 M");
        assertFalse(ok, "88 joins do not settle at 12 M");
        (ok,,) = _fits(0, 87, true); // the control
        assertTrue(ok, "87 joins settle at 12 M");
        bytes32 before = _state(h);
        (ok,,) = _run(_joinCd(_idx(0, 88)), BLOCK);
        assertFalse(ok);
        assertEq(_state(h), before, "88 joins at 12 M write nothing");
    }

    function test_fit_local() public {
        vm.skip(!vm.envOr("MEMBER_KEYS_FIT", false));
        _fitAt(1);
    }

    function test_fit_deepest() public {
        vm.skip(!vm.envOr("MEMBER_KEYS_FIT", false));
        _fitAt(16);
    }
}
