// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {UARegistry} from "../../src/ua/UARegistry.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {UAMemberKeysLib} from "../../src/ua/UAMemberKeysLib.sol";
import {MemberKeysBase, MemberKeysHarness} from "./UAMemberKeysBase.sol";

/// The list of member keys (CTR-UA-0077; plan 2026-12-13-fndsa-multi-l01 Task 21), the records held in the list's own
/// generation: the tie to the registry, each refusal by name beside its control (a refused call writes nothing: every page
/// address, the length and the account count as before), a key in the list once after every call, a change touches its pages
/// only, pages of 128, and the keys of a use against the vector rows. UNAUDITED.
contract UAMemberKeysTest is MemberKeysBase {
    MemberKeysHarness internal h;
    bytes32[] internal m; // 12 `fndsa512` members, held in the harness's own generation

    function setUp() public override {
        super.setUp();
        (h,) = _line(1);
        m = _members(h, 1, 12);
    }

    /// The call refused with exactly `err` (the returned bytes compared: `vm.expectRevert` before a low-level call does not
    /// check them), and nothing written.
    function _refused(bytes memory cd, bytes memory err) internal {
        bytes32 before = _state(h);
        (bool ok, bytes memory ret) = address(h).call(cd);
        assertFalse(ok, "refused");
        assertEq(ret, err, "refused by name");
        assertEq(_state(h), before, "a refused call writes nothing");
    }

    function _join(uint16[] memory idx, bytes32[] memory uas) internal pure returns (bytes memory) {
        return abi.encodeCall(MemberKeysHarness.listJoin, (G, idx, uas));
    }

    function _replace(uint16[] memory idx, bytes32[] memory uas) internal pure returns (bytes memory) {
        return abi.encodeCall(MemberKeysHarness.listReplace, (G, idx, uas));
    }

    function _err(bytes4 sel, uint256 a) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(sel, a);
    }

    // ----- the tie to the registry -----

    function test_join_entryIsTheRecordsKeyPtr() public {
        h.listJoin(G, _idx(0, 3), _slice(m, 0, 3));
        for (uint256 i; i < 3; ++i) {
            assertEq(_entry(h, i), _keyPtr(h, m[i]), "the record's keyPtr");
            assertEq(_entry(h, i).code, bytes.concat(hex"00", _fk(1 + i)), "the registry's blob: 0x00 || pk");
        }
        assertEq(h.listLength(G), 3);
        assertEq(_pageEntries(h, 0), 3);
    }

    function test_join_notRegistered_refused() public {
        bytes32 ghost = UAKinds.uaOf(FN512, _fk(999));
        _refused(
            _join(_one(0), _u1(ghost)), abi.encodeWithSelector(UAMemberKeysLib.MemberNotRegistered.selector, ghost)
        );
        h.listJoin(G, _one(0), _u1(_member(h, 999))); // the control: registered
    }

    function test_join_otherKind_refused() public {
        bytes32[3] memory other = [
            _register(h, UAKinds.FNDSA1024, bytes.concat(hex"0a", new bytes(1792))),
            _register(h, UAKinds.MLDSA65, new bytes(1952)),
            _msig(h)
        ];
        uint16[3] memory kinds = [UAKinds.FNDSA1024, UAKinds.MLDSA65, UAKinds.MSIG];
        for (uint256 i; i < 3; ++i) {
            _refused(
                _join(_one(0), _u1(other[i])),
                abi.encodeWithSelector(UAMemberKeysLib.MemberKind.selector, other[i], kinds[i])
            );
        }
        h.listJoin(G, _one(0), _u1(m[0])); // the control
    }

    function test_join_index1024_refused() public {
        _refused(_join(_one(1024), _u1(m[0])), _err(UAMemberKeysLib.MemberIndexRange.selector, 1024));
        _refused(_join(_one(65_535), _u1(m[0])), _err(UAMemberKeysLib.MemberIndexRange.selector, 65_535));
        h.listJoin(G, _one(1023), _u1(m[0])); // the control: the last index
        assertEq(h.listLength(G), 1024);
        assertEq(_entry(h, 1023), _keyPtr(h, m[0]));
        assertEq(_pageEntries(h, 7), 128);
        for (uint256 p; p < 7; ++p) {
            assertEq(h.listPage(G, p), address(0), "only page 7 written");
        }
    }

    function test_join_indexTaken_refused() public {
        h.listJoin(G, _one(5), _u1(m[0]));
        _refused(_join(_one(5), _u1(m[1])), _err(UAMemberKeysLib.MemberIndexTaken.selector, 5));
        h.listJoin(G, _one(6), _u1(m[1])); // the control: a vacant index
    }

    function test_join_indexTakenInTheSameCall_refused() public {
        _refused(_join(_two(5, 5), _u2(m[0], m[1])), _err(UAMemberKeysLib.MemberIndexTaken.selector, 5));
        h.listJoin(G, _two(5, 6), _u2(m[0], m[1])); // the control
    }

    // ----- a key in the list once, after every call -----

    function _twice(address blob) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(UAMemberKeysLib.MemberKeyTwice.selector, blob);
    }

    function test_join_keyAtAnotherIndex_refused() public {
        h.listJoin(G, _one(0), _u1(m[0]));
        _refused(_join(_one(1), _u1(m[0])), _twice(_keyPtr(h, m[0])));
        _refused(_join(_one(300), _u1(m[0])), _twice(_keyPtr(h, m[0]))); // in another page
        h.listJoin(G, _one(1), _u1(m[1])); // the control
    }

    function test_replace_keyAtAnotherIndex_refused() public {
        h.listJoin(G, _idx(0, 3), _slice(m, 0, 3));
        _refused(_replace(_one(2), _u1(m[0])), _twice(_keyPtr(h, m[0])));
        h.listReplace(G, _one(2), _u1(m[5])); // the control: a key not in the list
        assertEq(_entry(h, 2), _keyPtr(h, m[5]));
        assertTrue(_keyPtr(h, m[2]).code.length > 0, "the replaced blob stays");
    }

    function test_replace_sameKeySameIndex_onceAfterTheCall() public {
        h.listJoin(G, _idx(0, 3), _slice(m, 0, 3));
        h.listReplace(G, _one(1), _u1(m[1])); // the list after the call holds it once
        assertEq(_entry(h, 1), _keyPtr(h, m[1]));
    }

    /// Two entries of one call with one blob: in one page, in two pages; the replacement's form too.
    function test_call_twoEntriesOneBlob_refused() public {
        _refused(_join(_two(3, 4), _u2(m[0], m[0])), _twice(_keyPtr(h, m[0])));
        _refused(_join(_two(3, 200), _u2(m[0], m[0])), _twice(_keyPtr(h, m[0])));
        h.listJoin(G, _two(3, 200), _u2(m[0], m[1])); // the control
        h.listJoin(G, _idx(10, 3), _slice(m, 2, 3));
        _refused(_replace(_two(10, 11), _u2(m[7], m[7])), _twice(_keyPtr(h, m[7])));
        _refused(_replace(_two(3, 200), _u2(m[7], m[7])), _twice(_keyPtr(h, m[7])));
        h.listReplace(G, _two(3, 200), _u2(m[7], m[8])); // the control
    }

    /// A join of a blob an earlier entry of the same call wrote, entries apart; and a call whose last entry is the one refused.
    function test_call_blobOfAnEarlierEntry_refused() public {
        bytes32[] memory u = _slice(m, 0, 6);
        u[5] = m[0]; // entry 5 repeats entry 0
        _refused(_join(_idx(20, 6), u), _twice(_keyPtr(h, m[0])));
        u[5] = m[4]; // the last entry repeats the one before it
        _refused(_join(_idx(20, 6), u), _twice(_keyPtr(h, m[4])));
        u[5] = m[5]; // the control
        h.listJoin(G, _idx(20, 6), u);
        assertEq(h.listLength(G), 26);
    }

    /// The last entry of the list (index length − 1) repeats an entry already stored.
    function test_join_lastEntryOfTheList_refused() public {
        h.listJoin(G, _idx(0, 4), _slice(m, 0, 4));
        _refused(_join(_one(4), _u1(m[2])), _twice(_keyPtr(h, m[2])));
        _refused(_join(_one(4), _u1(m[3])), _twice(_keyPtr(h, m[3])));
        h.listJoin(G, _one(4), _u1(m[4])); // the control
    }

    /// A key moved within one call (a rotation): the list after the call holds each key once.
    function test_replace_rotation_accepted() public {
        h.listJoin(G, _idx(0, 3), _slice(m, 0, 3));
        bytes32[] memory u = new bytes32[](3);
        (u[0], u[1], u[2]) = (m[1], m[2], m[0]);
        h.listReplace(G, _idx(0, 3), u);
        assertEq(_entry(h, 0), _keyPtr(h, m[1]));
        assertEq(_entry(h, 2), _keyPtr(h, m[0]));
    }

    /// Several changes in one transaction (review C-1; L2's batch): `isolate` makes every call of the test its own transaction,
    /// so the marks of `_once` start empty there. Here a join, a leave and a join of the same key at another index run in one
    /// transaction: the second check's tag is fresh, so the first call's mark does not refuse the key, which is in the list
    /// once after each call; the control: a join of a key the list holds, in the same transaction, refused by name.
    function test_batch_marksOfAnEarlierCallOfTheTransaction() public {
        MemberKeysBatch b = new MemberKeysBatch();
        bytes[] memory cds = new bytes[](3);
        cds[0] = _join(_one(0), _u1(m[0]));
        cds[1] = abi.encodeCall(MemberKeysHarness.listLeave, (G, _one(0)));
        cds[2] = _join(_one(1), _u1(m[0]));
        b.run(h, cds);
        assertEq(_entry(h, 0), address(0));
        assertEq(_entry(h, 1), _keyPtr(h, m[0]));
        cds[0] = _join(_one(2), _u1(m[1]));
        cds[1] = _join(_one(3), _u1(m[2]));
        cds[2] = _join(_one(4), _u1(m[0]));
        bytes32 before = _state(h);
        vm.expectRevert(_twice(_keyPtr(h, m[0])));
        b.run(h, cds);
        assertEq(_state(h), before);
    }

    // ----- leave, replace of a vacant entry, the arguments -----

    function test_leave_vacatesNoIndexMoves() public {
        h.listJoin(G, _idx(0, 5), _slice(m, 0, 5));
        h.listLeave(G, _one(1));
        assertEq(_entry(h, 1), address(0), "vacant");
        assertEq(_entry(h, 4), _keyPtr(h, m[4]), "the last entry stays where it was");
        assertEq(_entry(h, 2), _keyPtr(h, m[2]));
        assertEq(h.listLength(G), 5, "no index moves");
        assertEq(_pageEntries(h, 0), 5);
        _refused(
            abi.encodeCall(MemberKeysHarness.listLeave, (G, _one(1))), _err(UAMemberKeysLib.MemberVacant.selector, 1)
        );
        _refused(
            abi.encodeCall(MemberKeysHarness.listLeave, (G, _one(9))), _err(UAMemberKeysLib.MemberVacant.selector, 9)
        );
        h.listJoin(G, _one(1), _u1(m[1])); // the left member joins again at its index
    }

    function test_replace_vacant_refused() public {
        h.listJoin(G, _idx(0, 2), _slice(m, 0, 2));
        _refused(_replace(_one(2), _u1(m[3])), _err(UAMemberKeysLib.MemberVacant.selector, 2));
        h.listLeave(G, _one(0));
        _refused(_replace(_one(0), _u1(m[3])), _err(UAMemberKeysLib.MemberVacant.selector, 0));
        h.listReplace(G, _one(1), _u1(m[3])); // the control
    }

    function test_args_refused() public {
        bytes memory e = abi.encodeWithSelector(UAMemberKeysLib.MemberArgs.selector);
        _refused(_join(new uint16[](0), new bytes32[](0)), e);
        _refused(_join(_two(0, 1), _u1(m[0])), e);
        _refused(_replace(_one(0), _u2(m[0], m[1])), e);
        _refused(abi.encodeCall(MemberKeysHarness.listLeave, (G, new uint16[](0))), e);
        h.listJoin(G, _two(0, 1), _u2(m[0], m[1])); // the control
    }

    // ----- a change touches its pages only; pages of 128 -----

    function test_change_touchesItsPagesOnly() public {
        bytes32[] memory more = _members(h, 100, 6);
        uint16[] memory x = new uint16[](6);
        (x[0], x[1], x[2], x[3], x[4], x[5]) = (0, 1, 130, 131, 500, 1000);
        h.listJoin(G, x, more);
        address[8] memory before;
        for (uint256 p; p < 8; ++p) {
            before[p] = h.listPage(G, p);
        }
        uint64 n0 = vm.getNonce(address(h));
        h.listReplace(G, _one(131), _u1(m[0])); // page 1 only
        assertEq(vm.getNonce(address(h)), n0 + 1, "one account: the one page written");
        for (uint256 p; p < 8; ++p) {
            if (p != 1) assertEq(h.listPage(G, p), before[p], "an untouched page keeps its address");
        }
        assertTrue(h.listPage(G, 1) != before[1]);
        assertEq(_entry(h, 130), _keyPtr(h, more[2]), "the page's other entry reads as before");
        assertEq(_entry(h, 500), _keyPtr(h, more[4]));
        h.listLeave(G, _one(500)); // page 3 only
        assertEq(vm.getNonce(address(h)), n0 + 2);
        assertEq(h.listPage(G, 7), before[7]);
        assertEq(_entry(h, 1000), _keyPtr(h, more[5]));
        assertEq(_entry(h, 0), _keyPtr(h, more[0]));
        // pages never written stay without an address
        assertEq(h.listPage(G, 2), address(0));
    }

    /// A call that sets entries in several pages writes each once: one account a page, each page's entries all there.
    function test_call_severalPages_eachWrittenOnce() public {
        bytes32[] memory u = _members(h, 200, 300);
        uint64 n0 = vm.getNonce(address(h));
        h.listJoin(G, _idx(0, 300), u); // pages 0, 1, 2
        assertEq(vm.getNonce(address(h)), n0 + 3, "three pages, three accounts");
        assertEq(_pageEntries(h, 0), 128, "a page is at most 128 entries");
        assertEq(_pageEntries(h, 1), 128);
        assertEq(_pageEntries(h, 2), 44);
        assertEq(h.listPage(G, 0).code.length, 1 + 20 * 128);
        for (uint256 i; i < 300; i += 37) {
            assertEq(_entry(h, i), _keyPtr(h, u[i]));
        }
        assertEq(_entry(h, 299), _keyPtr(h, u[299]));
        // scattered entries of one call in one page: one account
        n0 = vm.getNonce(address(h));
        uint16[] memory x = new uint16[](3);
        (x[0], x[1], x[2]) = (1, 64, 127);
        h.listReplace(G, x, _slice(m, 0, 3));
        assertEq(vm.getNonce(address(h)), n0 + 1);
    }

    // ----- the keys of a use -----

    function test_use_keysInAscendingOrder() public {
        h.listJoin(G, _idx(0, 10), _slice(m, 0, 10));
        uint16[] memory x = new uint16[](4);
        (x[0], x[1], x[2], x[3]) = (0, 3, 4, 9);
        (bytes memory input,,, uint256 count) = h.listInput(G, _bitmap(x), _hi(4));
        assertEq(count, 4);
        bytes memory want = bytes.concat(_fk(1), _fk(4), _fk(5), _fk(10));
        _assertKeys(input, want);
    }

    /// The region holds exactly the keys of the selected entries, `897 · popcount(bitmap)` bytes at `dst` (review C-2, the
    /// precondition of `copyKeys`): the input ends with the last key, and the count is the popcount.
    function test_use_regionOfExactlyTheKeys() public {
        h.listJoin(G, _idx(0, 10), _slice(m, 0, 10));
        uint16[] memory x = new uint16[](3);
        (x[0], x[1], x[2]) = (1, 6, 9);
        (bytes memory input,,, uint256 count) = h.listInput(G, _bitmap(x), 35 + 897 * 3);
        assertEq(count, 3);
        assertEq(input.length, 35 + 897 * 3);
        _assertKeys(input, bytes.concat(_fk(2), _fk(7), _fk(10)));
    }

    /// The keys at byte 35 of the input, nothing between them, nothing written before or after.
    function _assertKeys(bytes memory input, bytes memory want) internal pure {
        bytes memory got = new bytes(want.length);
        for (uint256 i; i < want.length; ++i) {
            got[i] = input[35 + i];
        }
        assertEq(got, want, "the keys, byte for byte");
        for (uint256 i; i < 35; ++i) {
            assertEq(uint8(input[i]), 0, "nothing before the keys");
        }
        for (uint256 i = 35 + want.length; i < input.length; ++i) {
            if (input[i] != 0) revert("written after the keys");
        }
    }

    function test_use_vacantSelected_refused() public {
        h.listJoin(G, _idx(0, 5), _slice(m, 0, 5));
        h.listLeave(G, _one(2));
        vm.expectRevert(_err(UAMemberKeysLib.MemberVacant.selector, 2));
        h.listInput(G, _full(5), _hi(5));
        uint16[] memory x = new uint16[](4);
        (x[0], x[1], x[2], x[3]) = (0, 1, 3, 4); // the control: the vacant entry not selected
        (bytes memory input,,, uint256 count) = h.listInput(G, _bitmap(x), _hi(4));
        assertEq(count, 4);
        _assertKeys(input, bytes.concat(_fk(1), _fk(2), _fk(4), _fk(5)));
        // a page never written, inside the length: vacant
        h.listJoin(G, _one(300), _u1(m[6]));
        vm.expectRevert(_err(UAMemberKeysLib.MemberVacant.selector, 200));
        h.listInput(G, _bitmap(_one(200)), _hi(1));
    }

    /// An absent page holds no entry, whatever code the chain has at address 0 (review CX-1): address 0's code naming a
    /// member's blob at entry 0 neither refuses that member's join at 128 (a sparse list: page 0 absent, length 129) nor
    /// gives a key for bit 0; the control: index 0 occupied, its key and the one at 128 in order.
    function test_absentPage_codeAtAddressZero_holdsNoEntry() public {
        vm.etch(address(0), abi.encodePacked(hex"00", _keyPtr(h, m[0])));
        h.listJoin(G, _one(128), _u1(m[0]));
        assertEq(h.listPage(G, 0), address(0), "page 0 absent");
        assertEq(h.listLength(G), 129);
        vm.expectRevert(_err(UAMemberKeysLib.MemberVacant.selector, 0));
        h.listInput(G, _bitmap(_one(0)), _hi(1));
        h.listJoin(G, _one(0), _u1(m[1]));
        (bytes memory input,,, uint256 count) = h.listInput(G, _bitmap(_two(0, 128)), _hi(2));
        assertEq(count, 2);
        _assertKeys(input, bytes.concat(_fk(2), _fk(1)));
    }

    function test_use_bitAtOrAboveLength_refused() public {
        h.listJoin(G, _idx(0, 5), _slice(m, 0, 5));
        vm.expectRevert(_err(UAMemberKeysLib.MemberBeyondLength.selector, 5));
        h.listInput(G, _full(6), _hi(6));
        vm.expectRevert(_err(UAMemberKeysLib.MemberBeyondLength.selector, 1023));
        h.listInput(G, _bitmap(_two(0, 1023)), _hi(2));
        h.listInput(G, _full(5), _hi(5)); // the control
    }

    /// The vector rows of `smartcontracts/vectors/fndsa-multi/vectors.json` with 64 keys or more (N = 64 and N = 513): a list of the row's keys gives the row's `keys` byte for byte with the full bitmap, and the keys of the set
    /// bits in order with a bitmap that has gaps.
    function test_use_vectorRows() public {
        vm.pauseGasMetering();
        string memory j = vm.readFile("../vectors/fndsa-multi/vectors.json");
        uint256 rows;
        for (uint256 r; vm.keyExistsJson(j, string.concat(".kat[", vm.toString(r), "]")); ++r) {
            bytes[] memory keys = vm.parseJsonBytesArray(j, string.concat(".kat[", vm.toString(r), "].keys"));
            if (keys.length < 64) continue;
            ++rows;
            MemberKeysHarness v = new MemberKeysHarness(chainUidA, address(0), _kinds());
            bytes32[] memory u = new bytes32[](keys.length);
            for (uint256 i; i < keys.length; ++i) {
                u[i] = _register(v, FN512, keys[i]);
            }
            for (uint256 from; from < keys.length; from += 128) {
                uint256 n = keys.length - from < 128 ? keys.length - from : 128;
                v.listJoin(G, _idx(from, n), _slice(u, from, n));
            }
            (bytes memory input,,, uint256 count) = v.listInput(G, _full(keys.length), _hi(keys.length));
            assertEq(count, keys.length);
            bytes memory want = _cat(keys);
            _assertKeys(input, want);
            // gaps: every third member, and the last
            uint16[] memory x = new uint16[]((keys.length + 2) / 3 + 1);
            bytes[] memory gapKeys = new bytes[](x.length);
            uint256 k;
            for (uint256 i; i < keys.length; i += 3) {
                gapKeys[k] = keys[i];
                x[k++] = uint16(i);
            }
            if ((keys.length - 1) % 3 != 0) {
                gapKeys[k] = keys[keys.length - 1];
                x[k++] = uint16(keys.length - 1);
            }
            assembly ("memory-safe") {
                mstore(x, k)
                mstore(gapKeys, k)
            }
            bytes memory gaps = _cat(gapKeys);
            (input,,, count) = v.listInput(G, _bitmap(x), _hi(k));
            assertEq(count, k);
            _assertKeys(input, gaps);
        }
        assertEq(rows, 2, "the rows N = 64 and N = 513");
    }

    /// The parts in order, in one allocation: a `bytes.concat` per part copies the whole buffer each time, so the frame's
    /// memory grows quadratically (131,639,616 B at the N = 513 row, above Foundry's default memory_limit of 2^25 B).
    function _cat(bytes[] memory parts) internal pure returns (bytes memory out) {
        uint256 n;
        for (uint256 i; i < parts.length; ++i) {
            n += parts[i].length;
        }
        out = new bytes(n);
        uint256 at;
        for (uint256 i; i < parts.length; ++i) {
            bytes memory b = parts[i];
            assembly ("memory-safe") {
                mcopy(add(add(out, 32), at), add(b, 32), mload(b))
            }
            at += b.length;
        }
    }
}

/// Runs the calls `cds` on `h` in order, in this one call (one transaction under `isolate`); a refusal reverts the whole batch
/// with its own bytes.
contract MemberKeysBatch {
    function run(MemberKeysHarness h, bytes[] calldata cds) external {
        for (uint256 i; i < cds.length; ++i) {
            (bool ok, bytes memory ret) = address(h).call(cds[i]);
            if (!ok) {
                assembly ("memory-safe") {
                    revert(add(ret, 32), mload(ret))
                }
            }
        }
    }
}
