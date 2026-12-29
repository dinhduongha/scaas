// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";

/// Zether pool L3 Task 9 (plan review U-18; ZAP-0079's ABI-calldata row): `ua/portable.json`'s `registrationCalldata`
/// rows, the six registration entries with 0, 1 and 2 `UAPaymentKemAttr` entries, are the registry's own ABI: each
/// row's selector is its entry's, its arguments decode and encode back to the row's bytes (`abi.encodeCall`), and the
/// decoded `attrs.paymentKems` holds the row's count; `UARegistered`'s topic 0 is the interface's event selector.
/// UNAUDITED.
contract UARegistrationCalldataTest is Test {
    function reencode(bytes calldata d) external pure returns (bytes memory out, uint256 n) {
        bytes4 s = bytes4(d[:4]);
        IUARegistry.UAAttrs memory a;
        if (s == IUARegistry.register.selector) {
            (uint16 k, bytes memory kd, IUARegistry.UAAttrs memory x, bytes memory p, bytes memory q) =
                abi.decode(d[4:], (uint16, bytes, IUARegistry.UAAttrs, bytes, bytes));
            (out, a) = (abi.encodeCall(IUARegistry.register, (k, kd, x, p, q)), x);
        } else if (s == IUARegistry.registerMsig.selector) {
            (
                IUARegistry.MsigStructure memory st,
                IUARegistry.UAAttrs memory x,
                IUARegistry.MemberSig[] memory p,
                bytes memory q
            ) = abi.decode(d[4:], (IUARegistry.MsigStructure, IUARegistry.UAAttrs, IUARegistry.MemberSig[], bytes));
            (out, a) = (abi.encodeCall(IUARegistry.registerMsig, (st, x, p, q)), x);
        } else if (s == IUARegistry.registerWebAuthn.selector) {
            (IUARegistry.WebAuthnKey memory key, IUARegistry.UAAttrs memory x, bytes memory p, bytes memory q) =
                abi.decode(d[4:], (IUARegistry.WebAuthnKey, IUARegistry.UAAttrs, bytes, bytes));
            (out, a) = (abi.encodeCall(IUARegistry.registerWebAuthn, (key, x, p, q)), x);
        } else if (s == IUARegistry.registerMuSig2.selector) {
            (uint16 k, IUARegistry.MuSig2Key memory key, IUARegistry.UAAttrs memory x, bytes memory p, bytes memory q) =
                abi.decode(d[4:], (uint16, IUARegistry.MuSig2Key, IUARegistry.UAAttrs, bytes, bytes));
            (out, a) = (abi.encodeCall(IUARegistry.registerMuSig2, (k, key, x, p, q)), x);
        } else if (s == IUARegistry.registerFrost.selector) {
            (uint16 k, IUARegistry.FrostKey memory key, IUARegistry.UAAttrs memory x, bytes memory p, bytes memory q) =
                abi.decode(d[4:], (uint16, IUARegistry.FrostKey, IUARegistry.UAAttrs, bytes, bytes));
            (out, a) = (abi.encodeCall(IUARegistry.registerFrost, (k, key, x, p, q)), x);
        } else if (s == IUARegistry.registerBlsMulti.selector) {
            (IUARegistry.BlsMultiKey memory key, IUARegistry.UAAttrs memory x, bytes memory p, bytes memory q) =
                abi.decode(d[4:], (IUARegistry.BlsMultiKey, IUARegistry.UAAttrs, bytes, bytes));
            (out, a) = (abi.encodeCall(IUARegistry.registerBlsMulti, (key, x, p, q)), x);
        } else {
            revert("not a registration entry");
        }
        n = a.paymentKems.length;
    }

    function _selectorOf(string memory entry) internal pure returns (bytes4) {
        bytes32 e = keccak256(bytes(entry));
        if (e == keccak256("register")) return IUARegistry.register.selector;
        if (e == keccak256("registerMsig")) return IUARegistry.registerMsig.selector;
        if (e == keccak256("registerWebAuthn")) return IUARegistry.registerWebAuthn.selector;
        if (e == keccak256("registerMuSig2")) return IUARegistry.registerMuSig2.selector;
        if (e == keccak256("registerFrost")) return IUARegistry.registerFrost.selector;
        if (e == keccak256("registerBlsMulti")) return IUARegistry.registerBlsMulti.selector;
        revert("unknown entry");
    }

    function test_registrationCalldataRows() public view {
        string memory pj = vm.readFile("../vectors/ua/portable.json");
        for (uint256 i = 0; i < 18; i++) {
            string memory r = string.concat(".registrationCalldata.rows[", vm.toString(i), "]");
            string memory entry = vm.parseJsonString(pj, string.concat(r, ".entry"));
            uint256 count = vm.parseJsonUint(pj, string.concat(r, ".paymentKemCount"));
            bytes memory data = vm.parseJsonBytes(pj, string.concat(r, ".calldata"));
            bytes4 sel = _selectorOf(entry);
            assertEq(bytes4(vm.parseJsonBytes(pj, string.concat(r, ".selector"))), sel, entry);
            assertEq(bytes4(data), sel, entry);
            (bytes memory again, uint256 n) = this.reencode(data);
            assertEq(again, data, entry);
            assertEq(n, count, entry);
        }
        assertFalse(vm.keyExistsJson(pj, ".registrationCalldata.rows[18]"), "18 rows");
        assertEq(
            vm.parseJsonBytes32(pj, ".registrationCalldata.uaRegistered.topic0"), IUARegistry.UARegistered.selector
        );
    }
}
