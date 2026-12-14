// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {PqzPoolDelivery, PqzPoolPublicDeposit, PqzPoolWithdraw} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {PqzPoolWithdrawBase} from "./PqzPoolWithdraw.t.sol";

/// @notice pqz-pool L2 Task 12 (PQP-0081, PQP-0009): the delivery record. Step 1 and the public deposit append one record per
///         non-empty delivery (`leafIndex`, `depositNo`, the SSTORE2 pointer of the delivery's bytes as sent), in landing order;
///         the empty form appends none; step 2 writes the deposit record, never the delivery record. A withdraw's pass
///         (Task 13) appends its change's record (`depositNo = 2^64 − 1`). On an `OFFCHAIN` `CREATOR` token (the Solidity tree;
///         a withdraw takes a delivery under `CREATOR` only, PQP-0032). UNAUDITED.
contract PqzPoolDeliveryTest is PqzPoolWithdrawBase {
    uint256 internal constant S_DELIVERIES = 134; // deliveries[i]: leafIndex (4 B) ‖ depositNo (8 B) ‖ pointer (20 B)
    uint32 internal constant NO_LEAF = type(uint32).max;

    function _count(address t) internal view returns (uint64) {
        return uint64(_pw(t, S_DEPOSIT_COUNT) >> 64);
    }

    function _rec(address t, uint256 i) internal view returns (uint32 leafIndex, uint64 depositNo, address ptr) {
        uint256 w = uint256(vm.load(t, bytes32(_at(i, S_DELIVERIES))));
        (leafIndex, depositNo, ptr) = (uint32(w), uint64(w >> 32), address(uint160(w >> 96)));
    }

    function _packed(PqzPoolDelivery memory d) internal pure returns (bytes memory) {
        return abi.encodePacked(d.kemScheme, d.kemCt, d.sealedNote, d.creatorMemo);
    }

    /// A step 1 of `alice` on `t` with delivery `d`; returns its deposit number.
    function _hidden(address t, uint256 seed, PqzPoolDelivery memory d) internal returns (uint64 n) {
        n = _depositCount(t);
        _land(t, _sinkArgs(t, seed, false), _c(seed), d);
    }

    /// A public deposit of `alice` on `t` with delivery `d` (her balance given by `_tok`); returns its deposit number.
    function _pubDep(address t, uint256 seed, PqzPoolDelivery memory d) internal returns (uint64 n) {
        n = _depositCount(t);
        PqzPoolPublicDeposit memory p = _pub(t, D1, 0, seed);
        p.delivery = d;
        _send(t, p);
    }

    /// A withdraw's pass on `t` (its current root, nothing paid but the fee) with delivery `d`; returns the change's index.
    function _pass(address t, uint256 seed, PqzPoolDelivery memory d) internal returns (uint32 i) {
        i = uint32(uint64(_pw(t, 0)));
        PqzPoolWithdraw memory w = _w(t, seed);
        (w.recipient, w.amount, w.delivery) = (0, 0, d);
        _withdraw(t, w);
    }

    /// An `OFFCHAIN` `CREATOR` token with `alice`'s public balance for eight public deposits.
    function _tok() internal returns (address t) {
        t = _offTok(4, true);
        _give(t, alice, 8 * D1 * SCALE);
    }

    function _deliveryLogs(Vm.Log[] memory logs) internal pure returns (uint256 k) {
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].topics.length > 0 && logs[i].topics[0] == IPqzPool.PoolDelivery.selector) ++k;
        }
    }

    // ------------------------------------------------------------------ the record

    /// Step 1 with a delivery: record 0 holds `leafIndex = 2^32 − 1`, the deposit's number and the pointer, `PoolDelivery(0,
    /// 2^32 − 1)`; its step 2 writes the leaf into the deposit record and leaves the delivery record as it was.
    function test_record_hidden_leafIndexSentinel_thenDepositRecords() public {
        address t = _tok();
        PqzPoolDelivery memory d = _dFull(1);
        vm.expectEmit(true, false, false, true, t);
        emit IPqzPool.PoolDelivery(0, NO_LEAF);
        uint64 n = _hidden(t, 120, d);
        assertEq(_count(t), 1);
        (uint32 li, uint64 dn, address ptr) = _rec(t, 0);
        assertEq(li, NO_LEAF, "leafIndex: the sentinel");
        assertEq(dn, n, "depositNo");
        assertTrue(ptr != address(0), "pointer");
        bytes32 before = vm.load(t, bytes32(_at(0, S_DELIVERIES)));
        _complete(t, _n(t, n, _c(121)));
        assertEq(vm.load(t, bytes32(_at(0, S_DELIVERIES))), before, "the delivery record unchanged by step 2");
        assertEq(_status(t, n), 2, "the deposit record: status 2");
        assertEq(uint32(_depositWord(t, n, 5) >> 64), 0, "the deposit record: leafIndex");
    }

    /// A public deposit with a delivery: the record holds the leaf's index and the deposit's number.
    function test_record_public_leafIndex() public {
        address t = _tok();
        _pubDep(t, 122, _dEmpty()); // leaf 0, no record
        vm.expectEmit(true, false, false, true, t);
        emit IPqzPool.PoolDelivery(0, 1);
        uint64 n = _pubDep(t, 123, _dFull(2));
        (uint32 li, uint64 dn,) = _rec(t, 0);
        assertEq(li, 1, "the leaf's index");
        assertEq(dn, n, "depositNo");
        assertEq(_count(t), 1);
    }

    /// The SSTORE2 data is the delivery's bytes as sent (`kemScheme ‖ kemCt ‖ sealedNote ‖ creatorMemo`, 1,815 B), for
    /// step 1 and the public deposit.
    function test_storedBytesEqualCalldata() public {
        address t = _tok();
        PqzPoolDelivery memory a = _dFull(3);
        PqzPoolDelivery memory b = _dFull(4);
        _hidden(t, 124, a);
        _pubDep(t, 125, b);
        (,, address pa) = _rec(t, 0);
        (,, address pb) = _rec(t, 1);
        assertEq(_slice(pa.code, 1, pa.code.length - 1), _packed(a), "step 1's delivery");
        assertEq(_slice(pb.code, 1, pb.code.length - 1), _packed(b), "the public deposit's delivery");
        assertEq(pa.code.length, 1 + 1815);
    }

    /// The contract checks lengths only (any content lands: all zero, all 0xff), and the record names no recipient: its slot
    /// is exactly `leafIndex`, `depositNo`, `pointer`, the event carries the index (topic) and the leaf index (data) only.
    function test_lengthsOnly_noRecipientNamed() public {
        address t = _tok();
        PqzPoolDelivery memory z = PqzPoolDelivery(1, new bytes(1600), new bytes(133), new bytes(81));
        PqzPoolDelivery memory f = _dFull(5);
        for (uint256 i; i < f.kemCt.length; ++i) {
            f.kemCt[i] = 0xff;
        }
        vm.recordLogs();
        uint64 n = _pubDep(t, 126, z);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        _hidden(t, 127, f);
        (,, address ptr) = _rec(t, 0);
        assertEq(
            uint256(vm.load(t, bytes32(_at(0, S_DELIVERIES)))),
            uint256(0) | (uint256(n) << 32) | (uint256(uint160(ptr)) << 96),
            "the slot: leafIndex 0, depositNo, pointer"
        );
        uint256 k;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].topics.length > 0 && logs[i].topics[0] == IPqzPool.PoolDelivery.selector) {
                assertEq(logs[i].topics.length, 2, "one indexed field: the index");
                assertEq(logs[i].data, abi.encode(uint32(0)), "data: the leaf index only");
                ++k;
            }
        }
        assertEq(k, 1);
        assertEq(_count(t), 2);
    }

    /// A withdraw's pass with a delivery: the record holds the change's leaf index and `depositNo = 2^64 − 1` (no deposit),
    /// `PoolDelivery(index, changeIndex)`.
    function test_record_withdrawPass_depositNoSentinel() public {
        address t = _tok();
        _pubDep(t, 128, _dEmpty()); // leaf 0, no record
        vm.expectEmit(true, false, false, true, t);
        emit IPqzPool.PoolDelivery(0, 1);
        uint32 i = _pass(t, 129, _dFull(6));
        (uint32 li, uint64 dn, address ptr) = _rec(t, 0);
        assertEq(li, i, "the change's leaf index");
        assertEq(i, 1);
        assertEq(dn, type(uint64).max, "depositNo: 2^64 - 1");
        assertTrue(ptr != address(0));
        assertEq(_count(t), 1);
    }

    // ------------------------------------------------------------------ the log's order and the empty delivery (PQP-0009)

    /// One history: step 1 A with a delivery, a public deposit with one, a public deposit with the empty form, step 1 B
    /// with a delivery, a withdraw's pass with one, then the two step 2s in reverse order (B, A). The records read by index
    /// are the four non-empty ones at 0–3 in landing order; `depositNo` rises strictly among the deposits' records; `leafIndex`
    /// rises strictly among the leaf-carrying ones (the public deposit's, the withdraw's change, `depositNo = 2^64 − 1`); the
    /// empty-form deposit's leaf is in no record; both hidden records still hold `2^32 − 1` after their step 2.
    function test_delivery_orderInterleaved() public {
        address t = _tok();
        uint64 a = _hidden(t, 130, _dFull(10));
        uint64 p1 = _pubDep(t, 131, _dFull(11));
        uint64 p2 = _pubDep(t, 132, _dEmpty());
        uint64 b = _hidden(t, 133, _dFull(12));
        uint32 wc = _pass(t, 136, _dFull(15));
        _complete(t, _n(t, b, _c(134)));
        _complete(t, _n(t, a, _c(135)));
        assertEq(_count(t), 4, "four records");
        uint64[4] memory no = [a, p1, b, type(uint64).max];
        uint64 lastNo;
        uint32 lastLeaf;
        for (uint256 i; i < 4; ++i) {
            (uint32 li, uint64 dn, address ptr) = _rec(t, i);
            assertEq(dn, no[i], "landing order");
            assertTrue(ptr != address(0));
            assertTrue(li != uint32(_depositWord(t, p2, 5) >> 64), "the empty-form deposit's leaf is in no record");
            if (i == 0 || i == 2) assertEq(li, NO_LEAF, "a hidden record keeps the sentinel after its step 2");
            if (i < 3) {
                if (i > 0) assertGt(dn, lastNo, "depositNo rises strictly");
                lastNo = dn;
            }
            if (i == 1 || i == 3) {
                if (i == 3) assertGt(li, lastLeaf, "leafIndex rises strictly");
                lastLeaf = li;
            }
        }
        (uint32 lp,,) = _rec(t, 1);
        assertEq(lp, uint32(_depositWord(t, p1, 5) >> 64), "the public record carries its leaf");
        (uint32 lw,,) = _rec(t, 3);
        assertEq(lw, wc, "the withdraw's record carries its change's leaf");
        assertEq(uint32(_depositWord(t, b, 5) >> 64), 3, "B's leaf");
        assertEq(uint32(_depositWord(t, a, 5) >> 64), 4, "A's leaf");
        (,, address z) = _rec(t, 4);
        assertEq(z, address(0), "no fifth record");
    }

    /// Per entry that takes a delivery (step 1, the public deposit, the withdraw): the empty form leaves `deliveryCount` as it was, emits no
    /// `PoolDelivery` and leaves the slot at the old count zero; the same call with a populated delivery moves the count by
    /// one and emits once (the control).
    function test_delivery_emptyAppendsNothing() public {
        address t = _tok();
        for (uint256 e; e < 3; ++e) {
            uint64 c0 = _count(t);
            vm.recordLogs();
            if (e == 0) _hidden(t, 140, _dEmpty());
            else if (e == 1) _pubDep(t, 141, _dEmpty());
            else _pass(t, 144, _dEmpty());
            assertEq(_deliveryLogs(vm.getRecordedLogs()), 0, "no PoolDelivery");
            assertEq(_count(t), c0, "the count unchanged");
            assertEq(vm.load(t, bytes32(_at(c0, S_DELIVERIES))), bytes32(0), "the slot at the old count zero");
            vm.recordLogs();
            if (e == 0) _hidden(t, 142, _dFull(13));
            else if (e == 1) _pubDep(t, 143, _dFull(14));
            else _pass(t, 146, _dFull(16));
            assertEq(_deliveryLogs(vm.getRecordedLogs()), 1, "the control emits once");
            assertEq(_count(t), c0 + 1, "the control appends one");
        }
    }
}
