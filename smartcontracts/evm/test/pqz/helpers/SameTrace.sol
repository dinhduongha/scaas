// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test, Vm} from "forge-std/Test.sol";
import {VmSafe} from "forge-std/Vm.sol";

/// @notice One call run on a library and on the one before it, etched over its address from the same state: every account access (the
///         kind, the input, the slots before and after, the code created), the logs and the answer are equal. What it saves is in the
///         pinned gas tests: with a mocked `PQZ` the calldata floor binds here.
abstract contract SameTrace is Test {
    struct Trace {
        bytes ret;
        Vm.AccountAccess[] acc;
        Vm.Log[] logs;
    }

    function _same(address to, address lib, address before, bytes memory data, string memory what)
        internal
        returns (bytes32 h)
    {
        uint256 id = vm.snapshotState();
        Trace memory a = _trace(to, data);
        assertTrue(vm.revertToState(id));
        vm.etch(lib, before.code);
        Trace memory b = _trace(to, data);
        assertTrue(vm.revertToState(id));
        bool ran;
        (uint256 i, uint256 j) = (_first(a.acc, to), _first(b.acc, to));
        assertEq(a.acc.length - i, b.acc.length - j, string.concat(what, ": the accesses"));
        for (; i < a.acc.length; (++i, ++j)) {
            ran = ran || (a.acc[i].kind == VmSafe.AccountAccessKind.DelegateCall && a.acc[i].account == lib);
            _access(a.acc[i], b.acc[j], string.concat(what, ", access ", vm.toString(j)));
            h = keccak256(abi.encode(h, keccak256(abi.encode(a.acc[i]))));
        }
        assertEq(keccak256(abi.encode(a.logs)), keccak256(abi.encode(b.logs)), string.concat(what, ": the logs"));
        assertEq(a.ret, b.ret, string.concat(what, ": the answer"));
        assertTrue(ran, string.concat(what, ": the library ran"));
    }

    /// The call itself: the first recording of a test begins with the test libraries' own deployments.
    function _first(Vm.AccountAccess[] memory a, address to) private pure returns (uint256 i) {
        while (a[i].account != to) ++i;
    }

    function _access(Vm.AccountAccess memory a, Vm.AccountAccess memory b, string memory what) private pure {
        assertEq(uint8(a.kind), uint8(b.kind), string.concat(what, ": kind"));
        assertEq(a.account, b.account, string.concat(what, ": account"));
        assertEq(keccak256(a.data), keccak256(b.data), string.concat(what, ": input"));
        assertEq(keccak256(a.deployedCode), keccak256(b.deployedCode), string.concat(what, ": code created"));
        assertEq(a.storageAccesses.length, b.storageAccesses.length, string.concat(what, ": slots"));
        assertEq(
            keccak256(abi.encode(a.storageAccesses)),
            keccak256(abi.encode(b.storageAccesses)),
            string.concat(what, ": the slots' values")
        );
        assertEq(keccak256(abi.encode(a)), keccak256(abi.encode(b)), string.concat(what, ": the rest"));
    }

    function _trace(address to, bytes memory data) private returns (Trace memory t) {
        vm.recordLogs();
        vm.startStateDiffRecording();
        bool ok;
        (ok, t.ret) = to.call(data);
        t.acc = vm.stopAndReturnStateDiff();
        t.logs = vm.getRecordedLogs();
        assertTrue(ok, "landed");
        assertTrue(t.acc.length > 4 && t.logs.length != 0, "recorded");
    }

    /// The relayed form's answer: the typehash, the struct's words and the self-call.
    function _sameAnswer(address lib, address before, bytes4 fn, bytes memory args, string memory what) internal view {
        bytes memory was = _answer(before, fn, args);
        bytes memory now_ = _answer(lib, fn, args);
        (bytes32 th, bytes memory words, bytes memory call) = abi.decode(now_, (bytes32, bytes, bytes));
        (bytes32 th0, bytes memory words0, bytes memory call0) = abi.decode(was, (bytes32, bytes, bytes));
        assertEq(th, th0, what);
        assertEq(words, words0, what);
        assertEq(keccak256(call), keccak256(call0), what);
        assertEq(words.length, 128);
        assertEq(now_.length, was.length, "one ABI answer");
    }

    function _answer(address lib, bytes4 fn, bytes memory args) private view returns (bytes memory ret) {
        bool ok;
        (ok, ret) = lib.staticcall(bytes.concat(fn, args));
        assertTrue(ok, "answered");
    }
}
