// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {IPqChat} from "../../src/pqchat/IPqChat.sol";
import {PqChatBase} from "./PqChatBase.sol";
import {SdkGasMeter} from "../gas/SdkGasMeter.sol";
import {sgPinKey} from "../gas/SdkGasOps.sol";

/// The SDK gas table's `app` rows of `PqChat` (controller call 2026-11-30, owner: no; clients/scaas-sdk/gas/inputs.json),
/// measured as `SdkGasMetered._measureMetered` measures (test/gas/SdkGasMeter.sol: these calls sit on EIP-7976's calldata
/// floor, which hides their execution gas in the transaction's total): the call by `SdkGasMeter`, itself the isolated
/// top-level call, less `SG_METER_CALL` (3,038, held by `SdkGasMetered._meterControl`), regular and EIP-8037 state gas apart
/// (the SDK adds the transaction row: 21,000 and 64 gas a calldata byte). The record's verifier is the stand-in (`MockVerifier`); the quote
/// adds the signer kind's verify row. The rows' kind is `app_3`, PqChat's factory class (CTR-CHAT-0002; wave-2 review B-3: an
/// app row is keyed by the contract's class, never by the entry's name alone). Keys, pinned in
/// `test/vectors/sdk_gas/PqChat.json` (`sgPinKey`; `SDK_GAS_WRITE=true` writes them):
/// - `createSession` (flat, `groupMode` 0) counted by `members` and, apart, by the `wraps` it carries (wave-2 review B-2: a
///   split creation sends fewer wraps than members; each wrap one ML-KEM-1024 ciphertext, the largest): the members' points
///   `app_3_createSession_n<N>_used_flat` (with `_regular`, `_state`) at the counts `_counts()` with one wrap (a session has two
///   UAs at least), the wraps' points `app_3_createSession_also<W>_used_flat`
///   at 64 members and the same counts of wraps (one at least); each line's worst neighbouring slope,
///   `app_3_createSession_per_item_flat` (a member) and `app_3_createSession_per_also_flat` (a wrap), the intercept
///   `app_3_createSession_used_flat` (the line `b + members x slope + wraps x slope'` at or above every point of both lines) and
///   its excess at 64 members and 64 wraps `app_3_createSession_overshoot_flat`; seven points of the diagonal too,
///   `app_3_createSession_m<M>w<W>_used_flat` at (2, 2), (8, 8), (16, 16), (24, 24), (32, 32), (48, 48) and (64, 64), in the
///   intercept's fit (reviews R2-B-5, R3-B-2, R3-X-4). Every point of the three lines is measured from the state before any
///   creation: no member indexed, the dearest case (an indexed member's 65 B of state are 99,450 gas less);
/// - `storeMessage` at a 64-B envelope `app_storeMessage_used_pqchat` (with `_regular`, `_state`) and its whole-gas slope a
///   byte up to 5,100 B (an ML-DSA-65 envelope of a 1,024-B bucket, spec §11; that point `app_storeMessage_size5100_pqchat`)
///   `app_storeMessage_per_byte_pqchat`; and at 24,416 B, the largest envelope a chain store takes (`PqChatStore`'s blob bound),
///   `app_storeMessage_size24416_pqchat`, at or under the line of the first two. The three points are the table's row of
///   `storeMessage` (clients/scaas-sdk/gas/inputs.json `kept_bytes`), whole and regular gas a byte apart.
/// UNAUDITED.
contract PqChatSdkGasTest is PqChatBase {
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
        sgPinKey(key, v);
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

    /// A creation of the first `m` members carrying the first `w` of their wraps, nonce `nonce`, measured under `key`.
    function _createMeasured(string memory key, uint256 m, uint256 w, uint64 nonce) internal returns (uint256) {
        (IPqChat.PqChatSession memory s, IPqChat.Wrap[] memory all) = _session(m, nonce, address(chat));
        IPqChat.Wrap[] memory ws = new IPqChat.Wrap[](w);
        for (uint256 i; i < w; ++i) {
            ws[i] = all[i];
        }
        IUARegistry.UASig memory sig = _sig(s.creator, h.session(s));
        return _measure(key, abi.encodeCall(IPqChat.createSession, (s, ws, sig)));
    }

    /// The worst slope between two neighbouring counts of `n` over the points `g`.
    function _slope(uint256[7] memory n, uint256[7] memory g) internal pure returns (uint256 slope) {
        for (uint256 k = 1; k < 7; ++k) {
            assertGe(g[k], g[k - 1], "the cost grows with the count");
            uint256 r = (g[k] - g[k - 1] + n[k] - n[k - 1] - 1) / (n[k] - n[k - 1]);
            if (r > slope) slope = r;
        }
    }

    function test_sdkGas_pqchat() public {
        uint256[7] memory n = _counts();
        for (uint8 i = 6; ids.length < n[6]; ++i) {
            _member(i);
        }
        // every point from this state (no member indexed yet: the dearest case) and put back after it; first seven of the
        // diagonal, (2, 2) to (64, 64) (reviews R2-B-5, R3-B-2)
        uint256 fresh = vm.snapshotState();
        uint256[7] memory inner = [uint256(2), 8, 16, 24, 32, 48, 64];
        uint256[7] memory gi;
        for (uint256 k; k < 7; ++k) {
            string memory c = vm.toString(inner[k]);
            gi[k] = _createMeasured(
                string.concat("app_3_createSession_m", c, "w", c, "_used_flat"), inner[k], inner[k], uint64(k + 15)
            );
            vm.revertToState(fresh);
        }
        // the members' line at one wrap, then the wraps' line at 64 members
        uint256[7] memory gm;
        uint256[7] memory gw;
        uint256[7] memory ws = [uint256(1), 2, 4, 8, 16, 32, 64];
        for (uint256 k; k < 7; ++k) {
            gm[k] = _createMeasured(
                string.concat("app_3_createSession_n", vm.toString(n[k]), "_used_flat"), n[k], 1, uint64(k + 1)
            );
            vm.revertToState(fresh);
        }
        for (uint256 k; k < 7; ++k) {
            gw[k] = _createMeasured(
                string.concat("app_3_createSession_also", vm.toString(ws[k]), "_used_flat"), 64, ws[k], uint64(k + 8)
            );
            vm.revertToState(fresh);
        }
        uint256 sm = _slope(n, gm);
        uint256 sw = _slope(ws, gw);
        // the intercept the largest `g - sm * m - sw * w` over both lines: the line at or above every point
        uint256 b;
        for (uint256 k; k < 7; ++k) {
            uint256 a = sm * n[k] + sw;
            if (gm[k] > a && gm[k] - a > b) b = gm[k] - a;
            a = sm * 64 + sw * ws[k];
            if (gw[k] > a && gw[k] - a > b) b = gw[k] - a;
        }
        for (uint256 k; k < 7; ++k) {
            uint256 a = (sm + sw) * inner[k];
            if (gi[k] > a && gi[k] - a > b) b = gi[k] - a;
        }
        assertGt(b, 0, "a positive intercept");
        for (uint256 k; k < 7; ++k) {
            assertGe(b + sm * n[k] + sw, gm[k], "the line at or above every members' point");
            assertGe(b + sm * 64 + sw * ws[k], gw[k], "the line at or above every wraps' point");
        }
        for (uint256 k; k < 7; ++k) {
            assertGe(b + (sm + sw) * inner[k], gi[k], "the line at or above every point inside the grid");
        }
        _pin("app_3_createSession_per_item_flat", sm);
        _pin("app_3_createSession_per_also_flat", sw);
        _pin("app_3_createSession_used_flat", b);
        _pin("app_3_createSession_overshoot_flat", b + sm * 64 + sw * 64 - gw[6]);

        // three new hints: the slope between the first two envelope lengths, each a first write of its hint
        uint256 lo = _measure(
            "app_storeMessage_used_pqchat",
            abi.encodeCall(IPqChat.storeMessage, (1, bytes8(keccak256("lo")), new bytes(64)))
        );
        uint256 hi = _measure(
            "app_storeMessage_size5100_pqchat",
            abi.encodeCall(IPqChat.storeMessage, (1, bytes8(keccak256("hi")), new bytes(5100)))
        );
        uint256 slope = (hi - lo + 5100 - 64 - 1) / (5100 - 64);
        _pin("app_storeMessage_per_byte_pqchat", slope);
        uint256 top = _measure(
            "app_storeMessage_size24416_pqchat",
            abi.encodeCall(IPqChat.storeMessage, (1, bytes8(keccak256("top")), new bytes(24_416)))
        );
        assertLe(top, lo + slope * (24_416 - 64), "the largest envelope at or under the line");
    }
}
