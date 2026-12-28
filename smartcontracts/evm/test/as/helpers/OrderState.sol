// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {Vm, VmSafe} from "forge-std/Vm.sol";
import {IRegulatedToken} from "../../../src/regulated/IRegulatedToken.sol";
import {RegulatedLib} from "../../../src/regulated/RegulatedLib.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";

/// PFS-0020, PFS-0021 (spec 2026-12-27-payment-from-state.md) on one regulated token of any kind: what an order named is read
/// back by `order` alone, with a document hash and without one.
abstract contract OrderState is Test {
    /// Two orders of `subject` for `beneficiary`, `withDoc` with a document hash and `noDoc` with none, each forced against and
    /// revoked. `subject` holds 7 public units or more and is not frozen; `ref` is the freeze's reference.
    function _orderFromState(
        IRegulatedToken t,
        address compliance,
        address issuer,
        bytes32 subject,
        bytes32 beneficiary,
        bytes32 ref
    ) internal {
        bytes32 withDoc = _recordAndRead(t, compliance, "with", keccak256("document"), subject, beneficiary);
        bytes32 noDoc = _recordAndRead(t, compliance, "without", 0, subject, beneficiary);
        _orderRefused(t, compliance, subject, beneficiary, withDoc, noDoc);

        bytes32 uid = EnvKit.codeUidOf(address(t));
        vm.startPrank(issuer);
        t.freeze(subject, ref, withDoc, uid);
        t.forceTransfer(withDoc, 3, uid);
        t.forceTransfer(noDoc, 4, uid);
        vm.stopPrank();
        _holds(t, withDoc, "with", keccak256("document"), 0, 3);
        _holds(t, noDoc, "without", 0, 0, 4);

        vm.startPrank(compliance);
        t.revokeOrder(noDoc, "why none", uid);
        t.revokeOrder(withDoc, "why with", uid);
        vm.stopPrank();
        _holds(t, withDoc, "with", keccak256("document"), "why with", 3);
        IRegulatedToken.FreezeState memory s = t.freezeOf(subject);
        assertEq(s.ref, "why with", "PFS-0023: the freeze ended by the revocation");
        assertEq(s.refAct, 3);
        _holds(t, noDoc, "without", 0, "why none", 4);
    }

    /// Records it and reads it back; the document hash's word is written only when there is one.
    function _recordAndRead(IRegulatedToken t, address by, bytes32 orderId, bytes32 doc, bytes32 s, bytes32 b)
        private
        returns (bytes32 id)
    {
        id = keccak256(abi.encode(orderId, s, b));
        bytes32 uid = EnvKit.codeUidOf(address(t));
        vm.expectEmit(address(t));
        emit IRegulatedToken.OrderRecorded(id, orderId, s, b, 100, type(uint64).max, doc);
        vm.startStateDiffRecording();
        vm.prank(by);
        t.recordOrder(orderId, doc, s, b, 100, type(uint64).max, uid);
        uint256 at = _orderSlot(id);
        Vm.AccountAccess[] memory acc = vm.stopAndReturnStateDiff();
        assertTrue(_wrote(acc, address(t), at + 5), "control: the order id's word is written");
        assertEq(_wrote(acc, address(t), at + 6), doc != 0, "the document hash's word");
        assertFalse(_wrote(acc, address(t), at + 7), "no reason before a revocation");
        _holds(t, id, orderId, doc, 0, 0);
    }

    /// No order id is refused with and without a document hash; the same order under another document hash is the same
    /// record, whether it was recorded with one or with none.
    function _orderRefused(IRegulatedToken t, address by, bytes32 s, bytes32 b, bytes32 withDoc, bytes32 noDoc)
        private
    {
        bytes32 uid = EnvKit.codeUidOf(address(t));
        vm.startPrank(by);
        vm.expectRevert(IRegulatedToken.RefRequired.selector);
        t.recordOrder(0, keccak256("document"), s, b, 100, type(uint64).max, uid);
        vm.expectRevert(IRegulatedToken.RefRequired.selector);
        t.recordOrder(0, 0, s, b, 100, type(uint64).max, uid);
        vm.expectRevert(abi.encodeWithSelector(IRegulatedToken.OrderExists.selector, withDoc));
        t.recordOrder("with", 0, s, b, 100, type(uint64).max, uid);
        vm.expectRevert(abi.encodeWithSelector(IRegulatedToken.OrderExists.selector, noDoc));
        t.recordOrder("without", keccak256("document"), s, b, 100, type(uint64).max, uid);
        vm.stopPrank();
    }

    function _holds(IRegulatedToken t, bytes32 id, bytes32 orderId, bytes32 doc, bytes32 reason, uint256 done)
        private
        view
    {
        IRegulatedToken.OrderRecord memory o = t.order(id);
        assertEq(o.orderId, orderId, "the order id");
        assertEq(o.documentHash, doc, "the document hash, 0 for none");
        assertEq(o.reasonRef, reason, "the reason of the revocation");
        assertEq(o.revoked, reason != 0, "revoked");
        assertEq(o.executed, done, "executed");
        assertEq(keccak256(abi.encode(o.orderId, o.subject, o.beneficiary)), id, "the record names its own id");
    }

    /// `RegulatedStorage.orders[id]` (+4 of `scaas.regulated`).
    function _orderSlot(bytes32 id) private view returns (uint256) {
        RegulatedLib.RegulatedStorage storage r = RegulatedLib.$();
        IRegulatedToken.OrderRecord storage o = r.orders[id];
        uint256 at;
        assembly ("memory-safe") { at := o.slot }
        return at;
    }

    function _wrote(Vm.AccountAccess[] memory acc, address t, uint256 slot) private pure returns (bool) {
        for (uint256 i; i < acc.length; ++i) {
            VmSafe.StorageAccess[] memory sa = acc[i].storageAccesses;
            for (uint256 j; j < sa.length; ++j) {
                if (sa[j].isWrite && sa[j].account == t && uint256(sa[j].slot) == slot) return true;
            }
        }
        return false;
    }
}
