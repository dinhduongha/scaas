// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {IPqChat} from "../../src/pqchat/IPqChat.sol";
import {PqChatBase} from "./PqChatBase.sol";
import {SdkGasMeter} from "../gas/SdkGasMeter.sol";

/// The SDK gas table's `app` rows of `PqChat` (controller call 2026-11-30, owner: no; clients/scaas-sdk/gas/inputs.json),
/// measured as `SdkGasMetered._measureMetered` measures (test/gas/SdkGasMeter.sol: these calls sit on EIP-7976's calldata
/// floor, which hides their execution gas in the transaction's total): the call by `SdkGasMeter`, itself the isolated
/// top-level call, less `SG_METER_CALL` (3,038, held by `SdkGasMetered._meterControl`), regular and EIP-8037 state gas apart
/// (the SDK adds the transaction row: 21,000 and 64 gas a calldata byte). The record's verifier is the stand-in (`MockVerifier`); the quote
/// adds the signer kind's verify row. Keys, pinned in `test/vectors/sdk_gas.json` (`SDK_GAS_WRITE=true` writes them):
/// - `createSession` (flat, `groupMode` 0) counted by `members` (every member one ML-KEM-1024 wrap, the largest): the points
///   `app_createSession_n<N>_used_flat` (with `_regular`, `_state`) at the counts `_counts()` (a session has two UAs at
///   least), the line's worst slope
///   `app_createSession_per_item_flat` and intercept `app_createSession_used_flat` (at or above every point), its excess at
///   the largest count `app_createSession_overshoot_flat`;
/// - `storeMessage` at a 64-B envelope `app_storeMessage_used_pqchat` (with `_regular`, `_state`) and its whole-gas slope a
///   byte up to 5,100 B (an ML-DSA-65 envelope of a 1,024-B bucket, spec §11; that point `app_storeMessage_size5100_pqchat`)
///   `app_storeMessage_per_byte_pqchat`.
/// UNAUDITED.
contract PqChatSdkGasTest is PqChatBase {
    string internal constant SDK_GAS = "test/vectors/sdk_gas.json";
    uint256 internal constant SG_METER_CALL = 3_038;
    SdkGasMeter internal meter;

    function _counts() internal pure returns (uint256[7] memory) {
        return [uint256(2), 3, 4, 8, 16, 32, 64];
    }

    function _pin(string memory key, uint256 v) internal {
        this.sgPin(key, v);
    }

    /// As `SdkGasRows.sgPin`: written under `SDK_GAS_WRITE`, else asserted equal to the pin file.
    function sgPin(string calldata key, uint256 v) external {
        if (vm.envOr("SDK_GAS_WRITE", false)) {
            string memory out = vm.envOr("SDK_GAS_OUT", SDK_GAS);
            if (vm.exists(out)) vm.serializeJson("sdkgas", vm.readFile(out));
            vm.writeJson(vm.serializeUint("sdkgas", key, v), out);
        } else {
            assertEq(v, vm.parseJsonUint(vm.readFile(SDK_GAS), string.concat(".", key)), key);
        }
    }

    /// The call `cd` to `chat`, measured by the meter: its execution gas (regular + state) pinned under `key`, with
    /// `key_regular` and `key_state`.
    function _measure(string memory key, bytes memory cd) internal returns (uint256 g) {
        if (address(meter) == address(0)) meter = new SdkGasMeter();
        uint256 used = meter.measure(address(chat), cd);
        Vm.Gas memory u = vm.lastFrameGas();
        uint256 state = uint256(int256(u.gasStateUsed));
        g = used - SG_METER_CALL;
        _pin(string.concat(key, "_regular"), g - state);
        _pin(string.concat(key, "_state"), state);
        _pin(key, g);
    }

    function test_sdkGas_pqchat() public {
        uint256[7] memory n = _counts();
        for (uint8 i = 6; ids.length < n[6]; ++i) {
            _member(i);
        }
        uint256[7] memory g;
        for (uint256 k; k < 7; ++k) {
            (IPqChat.PqChatSession memory s, IPqChat.Wrap[] memory w) = _session(n[k], uint64(k + 1), address(chat));
            IUARegistry.UASig memory sig = _sig(s.creator, h.session(s));
            g[k] = _measure(
                string.concat("app_createSession_n", vm.toString(n[k]), "_used_flat"),
                abi.encodeCall(IPqChat.createSession, (s, w, sig))
            );
        }
        // the worst slope between two neighbouring counts, the intercept the largest `g - s * n`: at or above every point
        uint256 slope;
        for (uint256 k = 1; k < 7; ++k) {
            assertGe(g[k], g[k - 1], "the cost grows with the count");
            uint256 r = (g[k] - g[k - 1] + n[k] - n[k - 1] - 1) / (n[k] - n[k - 1]);
            if (r > slope) slope = r;
        }
        uint256 b;
        for (uint256 k; k < 7; ++k) {
            if (g[k] > slope * n[k] && g[k] - slope * n[k] > b) b = g[k] - slope * n[k];
        }
        assertGt(b, 0, "a positive intercept");
        for (uint256 k; k < 7; ++k) {
            assertGe(b + slope * n[k], g[k], "the line at or above every point");
        }
        _pin("app_createSession_per_item_flat", slope);
        _pin("app_createSession_used_flat", b);
        _pin("app_createSession_overshoot_flat", b + slope * n[6] - g[6]);

        // two new hints: the slope between the two envelope lengths, each a first write of its hint
        uint256 lo = _measure(
            "app_storeMessage_used_pqchat",
            abi.encodeCall(IPqChat.storeMessage, (1, bytes8(keccak256("lo")), new bytes(64)))
        );
        uint256 hi = _measure(
            "app_storeMessage_size5100_pqchat",
            abi.encodeCall(IPqChat.storeMessage, (1, bytes8(keccak256("hi")), new bytes(5100)))
        );
        _pin("app_storeMessage_per_byte_pqchat", (hi - lo + 5100 - 64 - 1) / (5100 - 64));
    }
}
