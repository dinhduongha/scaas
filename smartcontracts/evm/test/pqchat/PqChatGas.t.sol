// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {EnvKit} from "../helpers/EnvKit.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {Vm} from "forge-std/Vm.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {IPqChat} from "../../src/pqchat/IPqChat.sol";
import {PqChatTypes} from "../../src/pqchat/PqChatTypes.sol";
import {PqChat} from "../../src/pqchat/PqChat.sol";
import {PqChatTopics} from "../../src/pqchat/PqChatTopics.sol";
import {PqChatLib} from "../../src/pqchat/PqChatLib.sol";
import {PqChatTree} from "../../src/pqchat/PqChatTree.sol";
import {PqChatTreeViews} from "../../src/pqchat/PqChatTreeViews.sol";
import {PqChatTreeMembers} from "../../src/pqchat/PqChatTreeMembers.sol";
import {PqTopicsBase} from "./PqTopicsBase.sol";
import {sizeBaseline} from "../../script/SizeBaseline.sol";

/// A CREATE2 in its own call, so `vm.lastCallGas` is that deployment's transaction (`isolate = true`).
contract Create2Once {
    function deploy(bytes memory code, bytes32 salt) external returns (address a) {
        assembly ("memory-safe") {
            a := create2(0, add(code, 32), mload(code), salt)
        }
        require(a != address(0), "create2");
    }
}

/// Plan 3c T90 (UA-7 T9, PT4; owner 2026-11-10: the 2-person chat first):
// gas rows of `PqChat`, `isolate = true`, so each
/// figure is one transaction's: `vm.lastCallGas()` regular gas (intrinsic and calldata floor included) and the EIP-8037

// // state gas apart. Signatures go through the stand-in verifier (`MockVerifier`, no work), so a row is `PqChat`'s and the
/// registry's own cost; a real signer adds its verifier's gas (regular):
// FN-DSA-512 about 2.3 M, ML-DSA-65 on the cached key
/// about 5.8 M, an EIP-8355 precompile about 0.2 M (spec §11; pinned in `test/ua`). New pins:
// regular within ±500 gas, state
/// exact; a move needs old -> new figures in its commit.
contract PqChatGasTest is PqTopicsBase {
    uint256 internal constant SLACK = 500;
    // round 3r T4 (R1, Q4: `factoryInfo()` six words, no owner):
    // 27,825 -> 27,801 B; regular 1,908,760 -> 1,906,679; state
    // 43,147,530 -> 43,110,810 (-24 x 1,530)
    // Fable D P3-1 (2026-11-11, `initialize` checks `creating()`): 27,801 -> 27,999 B; regular 1,906,679 -> 1,921,243;
    // state 43,110,810 -> 43,413,750 (+198 x 1,530)
    // fix2 CTR-GOV-0026 (owner 2026-11-12, `rescue(asset)` to the constant dev address): 27,999 -> 28,776 B; regular
    // 1,921,243 -> 1,971,175; state 43,413,750 -> 44,602,560 (+777 x 1,530)
    // fix2 recheck-2 P3-1 (CTR-GOV-0027, `deployImplementation`'s last `chainUid_`:
    // one more calldata word, the EIP-7976 floor;
    // PqChat unchanged): regular 1,971,175 -> 1,973,256
    // pqvault R3 (CTR-PQV-0012:
    // the group code in `PqGroupBase`, its errors through `_fail`; behaviour unchanged, CTR-PQV-0015):
    // 28,776 -> 29,152 B; regular 1,973,256 -> 1,998,222; state 44,602,560 -> 45,177,840 (+376 x 1,530)
    // code-format F2 (`bytecode_hash = "none"`:
    // the metadata hash leaves runtime and init code, 41 B each; code unchanged):
    // 29,152 -> 29,111 B; regular 1,998,222 -> 1,996,141; state 45,177,840 -> 45,115,110 (-41 x 1,530)

    //    // pqvault review F1 / F2 / F7 (controller call 2026-11-21, `PqGroupBase._liveAdmin` and the author check at completion; O2 (a)
    // precedent): 29,111 -> 29,383 B; regular 1,996,141 -> 2,012,785; state 45,115,110 -> 45,531,270 (+272 x 1,530)
    // pqvault review F3 in PqChat too (controller call 2026-11-21, `PqGroupBase._removable`:
    // an admin that is no member is
    // removable): 29,383 -> 29,412 B; regular 2,012,785 -> 2,014,866; state 45,531,270 -> 45,575,640 (+29 x 1,530)
    // CTR-CHAT-0023 (owner 2026-11-23: the signature-storage setting, its views, the kept blobs and the `_authorOf` hook):
    // 29,412 ->
    // 31,419 B; regular 2,014,866 -> 2,145,938; state 45,575,640 -> 48,646,350 (+2,007 x 1,530)
    // owner (M) 2026-11-23, CTR-CHAT-0024: members by `(ua, keyId)`, the distinct-UA count:
    // 31,419 -> 31,897 B; regular 2,145,938
    // -> 2,177,145; state 48,646,350 -> 49,377,690 (+478 x 1,530)
    // CTR-CHAT-0025 (owner 2026-11-23, `groupMode`, one word more in calldata and the record, the last field):
    // 31,897 -> 32,069 B; regular 2,177,145 ->
    // 2,187,548; state 49,377,690 -> 49,640,850 (+172 x 1,530)
    // TreeKEM T3a part 1 (`PqGroupBase._land` split into `_storeWraps` and `_complete`, `_authorOf` moved to `PqChatCore`):
    // 32,069 -> 32,104 B; regular 2,187,548 -> 2,189,628; state 49,640,850 -> 49,694,400 (+35 x 1,530)
    // TreeKEM T3a (CTR-CHAT-0026: the immutable `TREE`, its check in the constructor, the dispatch of `createSession` and
    // `addWraps` to it, `rekey` refused on a tree session, `modules()` of two, `groupMode` 1 accepted):
    // 32,104 -> 32,695 B; regular 2,189,628 -> 2,247,883; state 49,694,400 -> 50,598,630 (+591 x 1,530)
    // TreeKEM T3b (CTR-CHAT-0027: the six tree entries forwarded, `postMessage` forwarded and `leave` / `remove` / `epochOf`
    // refused on a tree session, `_blob` and the message tail in `PqChatCore`): 32,695 -> 33,905 B; regular 2,247,883 ->
    // 2,329,022; state 50,598,630 -> 52,449,930 (+1,210 x 1,530). The flat entries pay the tree-session read (one cold
    // slot, `_isTree`): postMessage 157,767 -> 160,139 (warm list 157,779 -> 160,151), leave 150,721 -> 153,039, remove
    // 176,666 -> 179,122.
    // TreeKEM T3c (spec §6: `leaveAt`, `leaveSig` and `removalAt` read a tree session's records): 33,905 -> 34,743 B;
    // regular 2,329,022 -> 2,383,116; state 52,449,930 -> 53,732,070 (+838 x 1,530); asked x 1.05 58,920,945 of 60 M.
    // TreeKEM T3d (owner 2026-11-24, option A: the immutable `VIEWS` and its check in the constructor, the `fallback` to
    // the read-only `PqChatTreeViews`, `modules()` of three, its interface id in `supportsInterface`): 34,743 -> 34,912 B;
    // regular 2,383,116 -> 2,410,162; state 53,732,070 -> 53,990,640 (+169 x 1,530); asked x 1.05 59,220,842 of 60 M.
    // Owner 2026-11-24 (the pre-approved split): `treeLeave` / `treeRemove` forwarded to `PqChatTreeMembers`, the immutable
    // `MEMBERS` and its check in the constructor, `modules()` of four: 34,912 -> 34,978 B; regular 2,410,162 -> 2,430,967;
    // state 53,990,640 -> 54,091,620 (+66 x 1,530); asked x 1.05 59,348,716 of 60 M.
    // E-3 in mode 0 (owner 2026-11-25: `leave` and `remove` moved to `PqChatTreeMembers`, forwarded): 34,978 -> 32,891 B;
    // regular 2,430,967 -> 2,293,654; state 54,091,620 -> 50,898,510 (-2,087 x 1,530); asked x 1.05 55,851,772 of 60 M.
    // A-15 (controller call 2026-11-25: an empty `addWraps` is `PqChatShape`): 32,891 -> 32,924 B; regular 2,293,654 ->
    // 2,295,734; state 50,898,510 -> 50,949,000 (+33 x 1,530); asked x 1.05 55,906,970 of 60 M.
    // The path-less delta P4 (C24, C41-C44: `pathless`, `confirmTag`, `pathRefreshBound`, the counter): 32,924 -> 33,354
    // B; regular 2,295,734 -> 2,324,861; state 50,949,000 -> 51,606,900 (+430 x 1,530); asked x 1.05 56,628,349 of 60 M.
    // CTR-CHAT-0029, CTR-CHAT-0031 (owner 2026-11-27, G1 and G5: `versionAt`'s stub returns six values): 33,354 -> 33,470 B;
    // regular 2,324,861 -> 2,331,103; state 51,606,900 -> 51,784,380 (+116 x 1,530); asked x 1.05 56,821,257 of 60 M.
    // CTR-CHAT-0030 (owner 2026-11-27, G2: the `entryRows` stub and `ENTRY_ROWS_MAX`): 33,470 -> 34,029 B; regular 2,331,103
    // -> 2,368,552; state 51,784,380 -> 52,639,650 (+559 x 1,530); asked x 1.05 57,758,612 of 60 M.
    // CTR-CHAT-0032 (owner 2026-11-28: no `fallback`, the 13 tree views declared, the signed-record step in the linked
    // `PqChatLib`): 34,029 -> 33,605 B; regular 2,368,552 -> 2,341,506; state 52,639,650 -> 51,990,930 (-424 x 1,530);
    // asked x 1.05 57,049,057 of 60 M.
    // Contract toolchain round 2026-11-29 (solc 0.8.38, OpenZeppelin 5.7.0 codegen): 33,605 -> 33,532 B; regular 2,341,506
    // -> 2,335,264; state 51,990,930 -> 51,879,240 (-73 x 1,530); asked x 1.05 56,925,229 of 60 M.
    // ARCH-POS-0033 (owner 2026-11-30: `groupMode` 2, the tree's size per session in the record and the tree, `PqChatTreeSigner`): 33,532 -> 33,776 B; regular 2,335,264
    // -> 2,351,908; state 51,879,240 -> 52,252,560 (+244 x 1,530); asked x 1.05 57,334,691 of 60 M.
    // ARCH-POS-0033 (`addPathList` in pages, its five-argument forwarder): 33,776 -> 33,840 B; regular 2,351,908 -> 2,356,069;
    // state 52,252,560 -> 52,350,480 (+64 x 1,530); asked x 1.05 57,441,876 of 60 M.
    // CTR-CHAT-0011 (owner 2027-01-01: `postMessage` refuses a member that left the epoch or was removed from it): 33,840 ->
    // 33,926 B; regular 2,356,069 -> 2,362,311; state 52,350,480 -> 52,482,060 (+86 x 1,530); asked x 1.05 57,586,589 of 60 M.
    uint256 internal constant RELEASE_REGULAR = 2_362_311;
    uint256 internal constant RELEASE_STATE = 52_482_060;
    // owner 2026-11-10 (group 3p): the topic `name` bound 128 -> 512 B, one PUSH2 for a PUSH1 twice:
    // 16,396 -> 16,398 B, state
    // 25,269,480 -> 25,272,540 (+2 x 1,530), regular unchanged
    // pqvault R3 (CTR-PQV-0012: the shared code from `PqGroupBase`, the env and nonce errors through `PqChatCore._fail`):
    // 16,398 ->
    // 16,449 B; regular 1,099,442 -> 1,101,523; state 25,272,540 -> 25,350,570 (+51 x 1,530)
    // code-format F2 (`bytecode_hash = "none"`, 41 B less runtime and init code; code unchanged):
    // 16,449 -> 16,408 B; regular
    // 1,101,523 -> 1,099,442; state 25,350,570 -> 25,287,840 (-41 x 1,530)
    // CTR-CHAT-0029, CTR-CHAT-0031 (G1 and G5: the times stored and read, the nonce in `entryOf` and `versionAt`): 16,408 ->
    // 16,800 B; regular 1,099,442 -> 1,124,408; state 25,287,840 -> 25,887,600 (+392 x 1,530); asked x 1.05 28,362,608
    // CTR-CHAT-0030 (G2: `entryRows`, its row reader and bound): 16,800 -> 18,523 B; regular 1,124,408 -> 1,236,756; state
    // 25,887,600 -> 28,523,790 (+1,723 x 1,530); asked x 1.05 31,248,573
    uint256 internal constant MODULE_RUNTIME = 18_523;
    uint256 internal constant MODULE_REGULAR = 1_236_756;
    uint256 internal constant MODULE_STATE = 28_523_790;
    // A-11 (the code review of 2026-11-24): the tree's three modules, first pins (2026-11-25), each under 60 M asked
    // The path-less delta P4 (C24, C41-C44), old -> new: PqChatTree 32,812 -> 33,711 B,
    // regular 2,166,743 -> 2,224,997, state 50,385,960 -> 51,761,430 (+899 x 1,530); PqChatTreeViews 9,640 -> 9,761 B,
    // 660,455 -> 666,697, 14,932,800 -> 15,117,930 (+121 x 1,530); PqChatTreeMembers (the base's checks) 13,981 -> 14,157
    // B, 941,324 -> 953,807, 21,574,530 -> 21,843,810 (+176 x 1,530)
    // ARCH-POS-0033 (owner 2026-11-30: `groupMode` 2, the tree's size per session in the record and the tree, `PqChatTreeSigner`): PqChatTree 33,711 -> 34,436 B,
    // regular 2,224,997 -> 2,272,849, state 51,761,430 -> 52,870,680 (+725 x 1,530), asked x 1.05 57,900,705
    // ARCH-POS-0033 (`addPathList` in pages): PqChatTree 34,436 -> 35,280 B, regular 2,272,849 -> 2,326,942, state 52,870,680
    // -> 54,162,000 (+844 x 1,530), asked x 1.05 59,313,389 of 60 M; PqChatTreeViews (`pathListOf` across the pages) 9,761
    // -> 9,962 B, 666,697 -> 681,260, 15,117,930 -> 15,425,460 (+201 x 1,530), asked x 1.05 16,912,056
    // CTR-UA-0079 (`UAKinds.kemAdmissible` in its tighter form): PqChatTree 35,280 -> 35,167 B, regular 2,326,942 -> 2,318,620,
    // state 54,162,000 -> 53,989,110 (-113 x 1,530), asked x 1.05 59,123,116
    uint256 internal constant TREE_REGULAR = 2_318_620;
    uint256 internal constant TREE_STATE = 53_989_110; // asked x 1.05 59,123,116
    uint256 internal constant VIEWS_RUNTIME = 9_962;
    uint256 internal constant VIEWS_REGULAR = 681_260;
    uint256 internal constant VIEWS_STATE = 15_425_460; // asked x 1.05 16,912,056
    // C10 32 -> 20 (owner 2026-11-25; the compiler's output for the new constant in C21's check):
    // runtime 13,506 -> 13,507 B; state 20,847,780 -> 20,849,310 (+1 x 1,530); regular 910,116 unchanged
    // E-2, A-16 (controller call 2026-11-25: at home an exit's UAs in the named epoch's lists too; a replica takes a repeat):
    // runtime 13,507 -> 13,981 B; regular 910,116 -> 941,324; state 20,849,310 -> 21,574,530 (+474 x 1,530)
    // ARCH-POS-0033 (owner 2026-11-30: `groupMode` 2, the tree's size per session in the record and the tree, `PqChatTreeSigner`): runtime 14,157 -> 14,529 B;
    // regular 953,807 -> 976,692; state 21,843,810 -> 22,412,970 (+372 x 1,530)
    uint256 internal constant MEMBERS_RUNTIME = 14_529;
    uint256 internal constant MEMBERS_REGULAR = 976_692;
    uint256 internal constant MEMBERS_STATE = 22_412_970; // asked x 1.05 24,559,145
    // CTR-CHAT-0032 (owner 2026-11-28): the linked library `PqChatLib`, first pins
    // ARCH-POS-0033 (owner 2026-11-30: `groupMode` 2, the tree's size per session in the record and the tree, `PqChatTreeSigner`): runtime 4,918 -> 4,996 B; regular
    // 348,379 -> 352,540; state 7,708,140 -> 7,827,480 (+78 x 1,530)
    uint256 internal constant LIB_RUNTIME = 4_996;
    uint256 internal constant LIB_REGULAR = 352_540;
    uint256 internal constant LIB_STATE = 7_827_480; // asked x 1.05 8,589,021

    function _row(string memory what, uint256 regular, uint256 state) internal {
        Vm.Gas memory g = vm.lastCallGas();
        uint256 s = uint256(int256(g.gasStateUsed));
        emit log_named_uint(string.concat("GAS ", what, " regular"), g.gasTotalUsed);
        emit log_named_uint(string.concat("GAS ", what, " state"), s);
        emit log_named_uint(string.concat("GAS ", what, " total"), g.gasTotalUsed + s);
        if (regular != 0 && !vm.envOr("GAS_MEASURE", false)) {
            // GAS_MEASURE=true: the figures, no pin
            assertApproxEqAbs(g.gasTotalUsed, regular, SLACK, string.concat(what, " regular"));
            assertEq(s, state, string.concat(what, " state"));
        }
    }

    function _msg(bytes32 sid, bytes32 eid, bytes32 sender, uint64 counter, uint256 size)
        internal
        pure
        returns (IPqChat.PqChatMessage memory m)
    {
        (m.sessionId, m.epochId, m.sender, m.device, m.counter) =
        (sid, eid, sender, bytes16(0x0190f5c0a1e07000800000000000d0c5), counter);
        m.parents = new bytes32[](2);
        (m.parents[0], m.parents[1]) = (keccak256("a"), keccak256("b"));
        m.ciphertext = new bytes(size);
    }

    // ----- 2 members (the main case) -----

    function test_gas_twoMembers() public {
        (IPqChat.PqChatSession memory s, IPqChat.Wrap[] memory w) = _session(2, 1, address(chat));
        IUARegistry.UASig memory sig = _sig(s.creator, h.session(s));
        vm.prank(STRANGER);
        bytes32 sid = chat.createSession(s, w, sig);
        // CTR-CHAT-0023 (the tests' instance at `sstore2`:
        // one SLOAD of the setting, the 32-B stand-in signature kept, 256 B more
        // per blob): 340,852 / 7,691,310 -> 344,756 / 8,082,990 (+256 x 1,530)
        // owner (M) 2026-11-23, CTR-CHAT-0024: members by `(ua, keyId)`, the distinct-UA count:
        // regular 344,756 -> 345,909
        // CTR-CHAT-0025 / CTR-PQV-0018 (owner 2026-11-23: `groupMode` in the session and create records, one word more, 0 only):
        // 345,909 / 8,082,990 -> 346,600 / 8,131,950
        // the path-less delta P4 (C24, C41-C44: the session's `pathRefreshBound` and `confirmTag`, 64 B more of record):
        // 346,600 / 8,131,950 -> 348,009 / 8,229,870
        // CTR-CHAT-0032 (owner 2026-11-28: the signed-record step by DELEGATECALL into the linked PqChatLib, the entry's calldata copied): regular 348,009 -> 356,047
        // ARCH-POS-0033 (the session's `uint16 treeLeaves`, one word more in calldata and the record): 356,047 / 8,229,870 -> 356,722 / 8,278,830
        _row("createSession 2 members, both wraps, index 2", 356_722, 8_278_830);

        (IPqChat.PqChatEpoch memory e, IPqChat.Wrap[] memory ew) = _epoch(sid, ids[1], 1, 1, sid, s.admins, s.members);
        sig = _sig(e.author, h.epoch(e));
        vm.prank(STRANGER);
        bytes32 e1 = chat.rekey(e, ew, sig);
        // CTR-CHAT-0023: 367,359 / 7,740,270 -> 371,249 / 8,131,950
        // owner (M) 2026-11-23, CTR-CHAT-0024: members by `(ua, keyId)`, the distinct-UA count:
        // regular 371,249 -> 373,424
        // TreeKEM T3a (CTR-CHAT-0027: `rekey` reads the tree namespace to refuse a tree session): regular 373,424 -> 375,895
        // E-3's replica rule (`_rights` reads the session's `home` flag): regular 375,895 -> 376,487
        // CTR-CHAT-0032 (owner 2026-11-28: the signed-record step by DELEGATECALL into the linked PqChatLib, the entry's calldata copied): regular 376,487 -> 384,774
        // ZAP-0054 Task 25a (the registry's reads dearer: its face carries the payment KEM selectors in its dispatch; CI run 47617177121): regular 384,774 -> 385,327
        _row("rekey 2 members, plain, first epoch list entry", 385_327, 8_131_950);

        (e, ew) = _epoch(sid, ids[0], 1, 2, e1, s.admins, s.members);
        sig = _sig(e.author, h.epoch(e));
        vm.prank(STRANGER);
        bytes32 e2 = chat.rekey(e, ew, sig);
        // CTR-CHAT-0023: 367,240 / 7,642,350 -> 371,131 / 8,034,030
        // owner (M) 2026-11-23, CTR-CHAT-0024: members by `(ua, keyId)`, the distinct-UA count:
        // regular 371,131 -> 373,306
        // TreeKEM T3a (the tree-session read in `rekey`): regular 373,306 -> 375,633
        // E-3's replica rule (`_rights` reads the session's `home` flag): regular 375,633 -> 376,225
        // CTR-CHAT-0032 (owner 2026-11-28: the signed-record step by DELEGATECALL into the linked PqChatLib, the entry's calldata copied): regular 376,225 -> 384,303
        _row("rekey 2 members, plain, next epoch list entry", 384_303, 8_034_030);

        IPqChat.PqChatMessage memory m = _msg(sid, e2, ids[1], 0, 1040); // a 1,024-B bucket + the GCM-SIV tag
        sig = _sig(m.sender, h.message(m));
        vm.prank(STRANGER);
        chat.postMessage(m, sig);
        // CTR-CHAT-0023: 153,744 / 2,732,580 -> 157,767 / 3,124,260
        // CTR-CHAT-0032 (owner 2026-11-28: the signed-record step by DELEGATECALL into the linked PqChatLib, the entry's calldata copied): regular 160,139 -> 167,129
        // CTR-CHAT-0011 (owner 2027-01-01: the sender's `left` flag read cold): regular 167,129 -> 169,248 (measured before it
        // 166,867: +2,381)
        _row("postMessage 2 members, 1,040 B ciphertext", 169_248, 3_124_260);

        m = _msg(sid, e2, ids[1], 1, 1040);
        sig = _sig(m.sender, h.message(m));
        vm.prank(STRANGER);
        chat.postMessage(m, sig);
        // CTR-CHAT-0023: 153,756 / 2,536,740 -> 157,779 / 2,928,420
        // CTR-CHAT-0032 (owner 2026-11-28: the signed-record step by DELEGATECALL into the linked PqChatLib, the entry's calldata copied): regular 160,151 -> 167,141
        // CTR-CHAT-0011 (the same read): regular 167,141 -> 169,260 (measured before it 166,879: +2,381)
        _row("postMessage 2 members, 1,040 B ciphertext, warm list", 169_260, 2_928_420);

        IPqChat.PqChatLeave memory l = IPqChat.PqChatLeave(sid, e2, ids[1], 9);
        sig = _sig(ids[1], h.leave(l));
        vm.prank(STRANGER);
        chat.leave(l, sig);
        // CTR-CHAT-0023 (`sstore2` keeps the leave record and its signature: a blob, the list's slots):
        // 107,485 / 97,920 ->
        // 150,721 / 1,116,900
        // E-3 in mode 0 (owner 2026-11-25: forwarded to `PqChatTreeMembers`; at home the head read from `epochsOf`; a
        // member already flagged refused, sc-E-5): regular 153,039 -> 169,067
        _row("leave 2 members", 169_067, 1_116_900);
    }

    /// Owner (M) 2026-11-23 (CTR-CHAT-0024): a member's device key is one more `(ua, keyId)` entry and one more wrap: a

    //    /// 2-member session whose creator adds a device key (3 wraps), and a plain rekey by the other member adding its own (4).
    function test_gas_deviceKeys() public {
        _devices(ids[0], 1);
        _devices(ids[1], 1);
        (IPqChat.PqChatSession memory s,) = _session(2, 1, address(chat));
        IPqChat.MemberKey[] memory m = new IPqChat.MemberKey[](3);
        (bytes32 a, bytes32 b) = (s.members[0].ua, s.members[1].ua);
        (m[0], m[1], m[2]) =
        (IPqChat.MemberKey(a, 0, bytes32(0)), IPqChat.MemberKey(a, 1, bytes32(0)), IPqChat.MemberKey(b, 0, bytes32(0)));
        s.members = m;
        IPqChat.Wrap[] memory w = _wraps(m, PqChatTypes.sessionId(s.creator, 1));
        s.wrapHashes = _hashes(w);
        IUARegistry.UASig memory sig = _sig(s.creator, h.session(s));
        vm.prank(STRANGER);
        bytes32 sid = chat.createSession(s, w, sig);
        // a device key adds one wrap:
        // +108,944 regular, +2,876,400 state (the wrap's 1,688 B, its slot, its MemberKey and hash
        // in the record) over the 2-wrap row
        // CTR-CHAT-0025 / CTR-PQV-0018 (owner 2026-11-23: `groupMode` in the session and create records, one word more, 0 only):
        // 453,528 / 10,959,390 -> 455,576 / 11,008,350
        // the path-less delta P4 (C24, C41-C44: the session's `pathRefreshBound` and `confirmTag`, 64 B more of record):
        // 455,576 / 11,008,350 -> 459,672 / 11,106,270
        // ARCH-POS-0033 (the session's `uint16 treeLeaves`, one word more in calldata and the record): 459,672 / 11,106,270 -> 461,720 / 11,155,230
        _row("createSession 2 members, 3 wraps (a device key)", 461_720, 11_155_230);
        IPqChat.MemberKey[] memory m4 = new IPqChat.MemberKey[](4);
        (m4[0], m4[1], m4[2], m4[3]) = (m[0], m[1], m[2], IPqChat.MemberKey(b, 1, bytes32(0)));
        (IPqChat.PqChatEpoch memory e, IPqChat.Wrap[] memory ew) = _epoch(sid, ids[1], 1, 1, sid, s.admins, m4);
        sig = _sig(e.author, h.epoch(e));
        vm.prank(STRANGER);
        chat.rekey(e, ew, sig);
        // +105,588 regular, +2,876,400 state per extra wrap over the plain 2-member rekey (373,424 / 8,131,950)
        _row("rekey 2 members, plain, 4 wraps (two device keys)", 584_600, 13_884_750);
    }

    function test_gas_twoMembersInChunks() public {
        (IPqChat.PqChatSession memory s, IPqChat.Wrap[] memory w) = _session(2, 1, address(chat));
        IUARegistry.UASig memory sig = _sig(s.creator, h.session(s));
        IPqChat.Wrap[] memory first = _slice(w, 0, 1);
        vm.prank(STRANGER);
        bytes32 sid = chat.createSession(s, first, sig);
        // CTR-CHAT-0023: 293,223 / 5,010,750 -> 297,087 / 5,402,430
        // owner (M) 2026-11-23, CTR-CHAT-0024: members by `(ua, keyId)`, the distinct-UA count:
        // regular 297,087 -> 298,235
        // CTR-CHAT-0025 / CTR-PQV-0018 (owner 2026-11-23: `groupMode` in the session and create records, one word more, 0 only):
        // 298,235 / 5,402,430 -> 298,914 / 5,451,390
        // the path-less delta P4 (C24, C41-C44: the session's `pathRefreshBound` and `confirmTag`, 64 B more of record):
        // 298,914 / 5,451,390 -> 300,271 / 5,549,310
        // CTR-CHAT-0032 (owner 2026-11-28: the signed-record step by DELEGATECALL into the linked PqChatLib, the entry's calldata copied): regular 300,271 -> 307,555
        // ARCH-POS-0033 (the session's `uint16 treeLeaves`, one word more in calldata and the record): 307,555 / 5,549,310 -> 308,237 / 5,598,270
        _row("createSession 2 members, one wrap", 308_237, 5_598_270);
        IPqChat.Wrap[] memory rest = _slice(w, 1, 2);
        vm.prank(STRANGER);
        chat.addWraps(sid, 1, rest);
        _row("addWraps one wrap, completing", 144_280, 2_865_690);
    }

    /// `storeMessage` of a 1,024-B bucket's envelope (spec §11: about 2.4 KB with FN-DSA-512, 5.1 KB with ML-DSA-65).
    function test_gas_storeMessage() public {
        bytes8 hint = bytes8(keccak256("hint"));
        bytes memory env = new bytes(2400);
        vm.prank(STRANGER);
        chat.storeMessage(1, hint, env);
        _row("storeMessage 2,400 B envelope, new hint", 177_048, 4_248_810);
        vm.prank(STRANGER);
        chat.storeMessage(1, hint, env);
        _row("storeMessage 2,400 B envelope, warm hint", 177_048, 4_150_890);
        env = new bytes(5100);
        vm.prank(STRANGER);
        chat.storeMessage(1, hint, env);
        _row("storeMessage 5,100 B envelope, warm hint", 351_128, 8_312_490);
    }

    // ----- groups (correct, not optimised for) -----

    function test_gas_groups() public {
        for (uint8 i = 6; i <= 20; ++i) {
            _member(i);
        }
        (IPqChat.PqChatSession memory s, IPqChat.Wrap[] memory w) = _session(10, 1, address(chat));
        IUARegistry.UASig memory sig = _sig(s.creator, h.session(s));
        vm.prank(STRANGER);
        chat.createSession(s, w, sig);
        // CTR-CHAT-0023 (the calldata floor holds the regular figure): state 32,269,230 -> 32,660,910
        // CTR-CHAT-0025 / CTR-PQV-0018 (owner 2026-11-23: `groupMode` in the session and create records, one word more, 0 only):
        // 1,356,696 / 32,660,910 -> 1,358,744 / 32,709,870
        // the path-less delta P4 (C24, C41-C44: the session's `pathRefreshBound` and `confirmTag`, 64 B more of record):
        // 1,358,744 / 32,709,870 -> 1,362,840 / 32,807,790
        // ARCH-POS-0033 (the session's `uint16 treeLeaves`, one word more in calldata and the record): 1,362,840 / 32,807,790 -> 1,364,888 / 32,856,750
        _row("createSession 10 members, all wraps", 1_364_888, 32_856_750);
        (s, w) = _session(20, 2, address(chat));
        sig = _sig(s.creator, h.session(s));
        vm.prank(STRANGER);
        bytes32 sid = chat.createSession(s, w, sig);
        // CTR-CHAT-0023: state 61,914,510 -> 62,306,190
        // CTR-CHAT-0025 / CTR-PQV-0018 (owner 2026-11-23: `groupMode` in the session and create records, one word more, 0 only):
        // 2,646,936 / 62,306,190 -> 2,648,984 / 62,355,150
        // the path-less delta P4 (C24, C41-C44: the session's `pathRefreshBound` and `confirmTag`, 64 B more of record):
        // 2,648,984 / 62,355,150 -> 2,653,080 / 62,453,070
        // ARCH-POS-0033 (the session's `uint16 treeLeaves`, one word more in calldata and the record): 2,653,080 / 62,453,070 -> 2,655,128 / 62,502,030
        _row("createSession 20 members, all wraps", 2_655_128, 62_502_030);
        (IPqChat.PqChatEpoch memory e, IPqChat.Wrap[] memory ew) = _epoch(sid, ids[3], 1, 1, sid, s.admins, s.members);
        sig = _sig(e.author, h.epoch(e));
        vm.prank(STRANGER);
        chat.rekey(e, ew, sig);
        // CTR-CHAT-0023: state 59,515,470 -> 59,907,150
        _row("rekey 20 members, plain", 2_648_984, 59_907_150);

        //        // all 20 wraps in one call ask more than 60 M ((regular + state) x 1.05), a create (67.8 M) and a rekey (65.3 M)
        // alike:
        // a 20-member record goes in chunks. The 20-member rows are warm (the 10-member session above wrote 11 of
        // the slots and a wrap blob in this test): a cold call is about 1.26 M higher (Fable P3-7).
        assertGt(uint256(2_646_936 + 62_306_190) * 105 / 100, 60_000_000, "20 wraps in one create: over 60 M");
        assertGt(uint256(2_648_984 + 59_907_150) * 105 / 100, 60_000_000, "20 wraps in one rekey: over 60 M");
        (s, w) = _session(20, 3, address(chat));
        sig = _sig(s.creator, h.session(s));
        vm.prank(STRANGER);
        sid = chat.createSession(s, _slice(w, 0, 10), sig);
        // CTR-CHAT-0023: 1,519,320 / 34,129,710 -> 1,525,793 / 34,521,390
        // owner (M) 2026-11-23, CTR-CHAT-0024: members by `(ua, keyId)`, the distinct-UA count:
        // regular 1,525,793 -> 1,540,631
        // CTR-CHAT-0025 / CTR-PQV-0018 (owner 2026-11-23: `groupMode` in the session and create records, one word more, 0 only):
        // 1,540,631 / 34,521,390 -> 1,541,381 / 34,570,350
        // the path-less delta P4 (C24, C41-C44: the session's `pathRefreshBound` and `confirmTag`, 64 B more of record):
        // 1,541,381 / 34,570,350 -> 1,542,894 / 34,668,270
        // CTR-CHAT-0032 (owner 2026-11-28: the signed-record step by DELEGATECALL into the linked PqChatLib, the entry's calldata copied): regular 1,542,894 -> 1,568,121
        // ARCH-POS-0033 (the session's `uint16 treeLeaves`, one word more in calldata and the record): 1,568,121 / 34,668,270 -> 1,568,897 / 34,717,230
        // ZAP-0054 Task 25a (the registry's reads dearer: its face carries the payment KEM selectors in its dispatch; CI run 47617177121): regular 1,568,897 -> 1,571,814
        _row("createSession 20 members, first 10 wraps", 1_571_814, 34_717_230);
        vm.prank(STRANGER);
        chat.addWraps(sid, 10, _slice(w, 10, 20));
        _row("addWraps 10 wraps, completing 20 members", 1_231_768, 26_990_730);
        assertTrue(chat.epochComplete(sid));
    }

    /// UA-7 P48 (owner 2026-11-10): a removal by the admin of a 3-member session, then the rekey that drops the member.
    function test_gas_remove() public {
        (IPqChat.PqChatSession memory s, IPqChat.Wrap[] memory w) = _session(3, 1, address(chat));
        bytes32 sid = _create(chat, s, w);
        IPqChat.PqChatRemove memory r = IPqChat.PqChatRemove(sid, sid, 1, _list(ids[2]), ids[0], 7);
        IUARegistry.UASig memory sig = _sig(ids[0], h.remove(r));
        vm.prank(STRANGER);
        chat.remove(r, sig);
        // pqvault review F2 / F7 (`_liveAdmin`: the admin's removed and left flags read cold):
        // regular 168,513 -> 173,112
        // CTR-CHAT-0023: 173,112 / 1,067,940 -> 176,666 / 1,459,620
        // E-3 in mode 0 (owner 2026-11-25: forwarded to `PqChatTreeMembers`; the head read from `epochsOf`, A-4):
        // regular 179,122 -> 184,160
        // E-2, A-16 (controller call 2026-11-25: the home flag read once more, the newly flagged count): 184,160 -> 184,888
        _row("remove 1 of 3 members", 184_888, 1_459_620);
        IPqChat.PqChatMessage memory pm = _msg(sid, sid, ids[1], 0, 1040);
        sig = _sig(pm.sender, h.message(pm));
        vm.prank(STRANGER);
        chat.postMessage(pm, sig);
        // CTR-CHAT-0011 (owner 2027-01-01), a new row: `left` and, the epoch having a removal, `removedOf` read cold; measured
        // before the check 167,782: +4,572
        _row("postMessage 3 members, 1,040 B ciphertext, a removal in the epoch", 172_354, 3_124_260);
        IPqChat.MemberKey[] memory m = new IPqChat.MemberKey[](2);
        (m[0], m[1]) = (s.members[0], s.members[1]);
        (IPqChat.PqChatEpoch memory e, IPqChat.Wrap[] memory ew) = _epoch(sid, ids[0], 1, 1, sid, s.admins, m);
        sig = _sig(e.author, h.epoch(e));
        vm.prank(STRANGER);
        chat.rekey(e, ew, sig);
        // pqvault review F1 (the completing child's author read from its record and checked against the removals):
        // regular
        // 382,412 -> 383,942
        // CTR-CHAT-0023 (and the author read through the record's offset word, `PqChat._authorOf`): 383,942 / 7,642,350
        // -> 389,335 / 8,034,030
        // owner (M) 2026-11-23, CTR-CHAT-0024: members by `(ua, keyId)`, the distinct-UA count:
        // regular 389,335 -> 391,869
        // TreeKEM T3a (the tree-session read in `rekey`): regular 391,869 -> 394,329
        // E-3's replica rule (`_rights`, `_complete` read the session's `home` flag): regular 394,329 -> 394,875
        // CTR-CHAT-0032 (owner 2026-11-28: the signed-record step by DELEGATECALL into the linked PqChatLib, the entry's calldata copied): regular 394,875 -> 403,229
        // ZAP-0054 Task 25a (the registry's reads dearer: its face carries the payment KEM selectors in its dispatch; CI run 47617177121): regular 403,229 -> 403,783
        _row("rekey dropping the removed member, 2 left", 403_783, 8_034_030);
    }

    // ----- topics (topics spec §6) -----

    function test_gas_topics() public {
        IPqChat.PqTopic memory t = _topicRec(ids[0], 1, true);
        t.about = new bytes(256);
        IUARegistry.UASig memory sig = _sig(t.admin, h.topic(t));
        vm.prank(STRANGER);
        bytes32 tid = chat.createTopic(t, sig);
        // CTR-CHAT-0023 (the release's dispatcher before the forward; the module unchanged): regular 179,045 -> 179,192
        // CTR-CHAT-0029, CTR-CHAT-0031 (the dispatcher and the module; postEntry and editEntry store the time): regular 179,192 -> 179,633
        _row("createTopic 256 B about", 179_633, 1_851_300);

        IPqChat.PqTopicWriter memory w = IPqChat.PqTopicWriter(tid, ids[1], true, 1);
        sig = _sig(ids[0], h.topicWriter(w));
        vm.prank(STRANGER);
        chat.setTopicWriter(w, sig);
        // CTR-CHAT-0023: regular 112,920 -> 113,046
        // CTR-CHAT-0029, CTR-CHAT-0031 (the dispatcher and the module; postEntry and editEntry store the time): regular 113,046 -> 113,350
        _row("setTopicWriter grant", 113_350, 293_760);

        IPqChat.PqTopicEntry memory p = _entryRec(tid, ids[0], 1, 0, new bytes(1024));
        sig = _sig(p.author, h.entry(p));
        vm.prank(STRANGER);
        bytes32 pid = chat.postEntry(p, sig);
        // CTR-CHAT-0023 (the release's dispatcher): regular 178,583 -> 178,686
        // TreeKEM T3a (the dispatcher with the tree module's selectors, `_forward(module)`): regular 178,686 -> 179,259
        // CTR-CHAT-0029, CTR-CHAT-0031 (the dispatcher and the module; postEntry and editEntry store the time): regular 179,259 -> 179,334
        _row("postEntry 1 KiB post", 179_334, 3_075_300);

        IPqChat.PqTopicEntry memory r = _entryRec(tid, ids[2], 1, pid, new bytes(256));
        sig = _sig(r.author, h.entry(r));
        vm.prank(STRANGER);
        chat.postEntry(r, sig);
        // CTR-CHAT-0023 (the release's dispatcher): regular 183,285 -> 183,388
        // CTR-CHAT-0029, CTR-CHAT-0031 (the dispatcher and the module; postEntry and editEntry store the time): regular 183,388 -> 183,879
        _row("postEntry 256 B reply", 183_879, 1_900_260);

        IPqChat.PqTopicEdit memory d = IPqChat.PqTopicEdit(pid, ids[0], 2, 2, "text/markdown", new bytes(1024));
        sig = _sig(d.author, h.edit(d));
        vm.prank(STRANGER);
        chat.editEntry(d, sig);
        // CTR-CHAT-0023 (the release's dispatcher): regular 144,427 -> 144,596
        // TreeKEM T3a (the dispatcher with the tree module's selectors): regular 144,596 -> 145,142
        // CTR-CHAT-0029, CTR-CHAT-0031 (the dispatcher and the module; postEntry and editEntry store the time): regular 145,142 -> 145,268
        _row("editEntry 1 KiB", 145_268, 2_487_780);

        IPqChat.PqTopicVote memory v = IPqChat.PqTopicVote(pid, ids[3], 1, 1);
        sig = _sig(v.voter, h.vote(v));
        vm.prank(STRANGER);
        chat.voteEntry(v, sig);
        // CTR-CHAT-0023 (the release's dispatcher): regular 101,326 -> 101,429
        // CTR-CHAT-0029, CTR-CHAT-0031 (the dispatcher and the module; postEntry and editEntry store the time): regular 101,429 -> 101,777
        _row("voteEntry first on the entry", 101_777, 195_840);
        v = IPqChat.PqTopicVote(pid, ids[3], -1, 2);
        sig = _sig(v.voter, h.vote(v));
        vm.prank(STRANGER);
        chat.voteEntry(v, sig);
        // CTR-CHAT-0023 (the release's dispatcher): regular 102,292 -> 102,395
        // CTR-CHAT-0029, CTR-CHAT-0031 (the dispatcher and the module; postEntry and editEntry store the time): regular 102,395 -> 102,743
        _row("voteEntry changed", 102_743, 0);
    }

    /// The release transaction (`deployImplementation` through the factory:
    // a CREATE2 of the whole implementation), as the deploy
    /// sends it:
    // regular x 64/63 (the gas a CREATE2 frame keeps back, `GovDeploy.t.sol`'s method) + EIP-8037 state, x 1.05

    //    /// (`DeploySend.s.sol`'s limit, NET-EVM-0011) within the 60 M every transaction asks (Step 5b), regular x 1.05 < 2^24.
    function test_gas_deployImplementation() public {
        bytes memory code = type(PqChat).creationCode;
        vm.prank(REGISTRAR);
        address r = f.deployImplementation(
            IOpenFactory.ReleaseId(3, 0, 2),
            1,
            IPqChat.initialize.selector,
            type(IPqChat).interfaceId,
            code,
            _args(),
            EnvKit.uidOf(address(f))
        );
        Vm.Gas memory g = vm.lastCallGas();
        (uint256 regular, uint256 state) = (uint256(g.gasTotalUsed) * 64 / 63, uint256(int256(g.gasStateUsed)));
        uint256 asked = (regular + state) * 105 / 100;
        emit log_named_uint("SIZE PqChat runtime", r.code.length);
        emit log_named_uint("SIZE PqChat init", code.length);
        emit log_named_uint("GAS deployImplementation PqChat regular x 64/63", regular);
        emit log_named_uint("GAS deployImplementation PqChat state", state);
        emit log_named_uint("GAS deployImplementation PqChat asked x 1.05", asked);
        assertLt(regular * 105 / 100, 1 << 24, "regular gas x 1.05 under 2^24 (EIP-7825)");
        assertLe(asked, 60_000_000, "the release transaction asks at most 60 M");
        if (!vm.envOr("GAS_MEASURE", false)) {
            assertEq(r.code.length, sizeBaseline("PqChat"), "the PqChat runtime (size-baseline/ row)");
            assertApproxEqAbs(regular, RELEASE_REGULAR, SLACK, "deployImplementation regular");
            assertEq(state, RELEASE_STATE, "deployImplementation state");
        }
    }

    /// The body modules' deployments (CTR-TOK-0030, 3C-D2; the tree's three, A-11): each its own CREATE2 transaction, the
    /// same rule; the onchain script sends them so, with an explicit limit (`PqChat.s.sol` `_module`).
    function test_gas_deployModule() public {
        _deployModule("PqChatTopics", type(PqChatTopics).creationCode, MODULE_RUNTIME, MODULE_REGULAR, MODULE_STATE);
        _deployModule("PqChatTree", type(PqChatTree).creationCode, sizeBaseline("PqChatTree"), TREE_REGULAR, TREE_STATE);
        _deployModule("PqChatTreeViews", type(PqChatTreeViews).creationCode, VIEWS_RUNTIME, VIEWS_REGULAR, VIEWS_STATE);
        _deployModule(
            "PqChatTreeMembers", type(PqChatTreeMembers).creationCode, MEMBERS_RUNTIME, MEMBERS_REGULAR, MEMBERS_STATE
        );
        // the linked library, its own CREATE2 as forge's deploy sends it (the factory argument is ignored by a library)
        _deployModule("PqChatLib", type(PqChatLib).creationCode, LIB_RUNTIME, LIB_REGULAR, LIB_STATE);
    }

    function _deployModule(string memory name, bytes memory creation, uint256 rt, uint256 pr, uint256 ps) internal {
        Create2Once probe = new Create2Once();
        bytes memory code = abi.encodePacked(creation, abi.encode(address(f)));
        address m = probe.deploy(code, keccak256(bytes(name)));
        Vm.Gas memory g = vm.lastCallGas();
        (uint256 regular, uint256 state) = (uint256(g.gasTotalUsed) * 64 / 63, uint256(int256(g.gasStateUsed)));
        uint256 asked = (regular + state) * 105 / 100;
        emit log_named_uint(string.concat("SIZE ", name, " runtime"), m.code.length);
        emit log_named_uint(string.concat("SIZE ", name, " init"), code.length);
        emit log_named_uint(string.concat("GAS deploy ", name, " regular x 64/63"), regular);
        emit log_named_uint(string.concat("GAS deploy ", name, " state"), state);
        emit log_named_uint(string.concat("GAS deploy ", name, " asked x 1.05"), asked);
        assertLt(regular * 105 / 100, 1 << 24, string.concat(name, ": regular gas x 1.05 under 2^24 (EIP-7825)"));
        assertLe(asked, 60_000_000, string.concat(name, ": the module transaction asks at most 60 M"));
        if (!vm.envOr("GAS_MEASURE", false)) {
            assertEq(m.code.length, rt, string.concat("the ", name, " runtime"));
            assertApproxEqAbs(regular, pr, SLACK, string.concat("deploy ", name, " regular"));
            assertEq(state, ps, string.concat("deploy ", name, " state"));
        }
    }

    function test_gas_createInstance() public {
        bytes memory init = abi.encodeCall(IPqChat.initialize, (MetaTxLib.pad(STRANGER), 2)); // the owner is the creator (D P3-1)
        vm.prank(STRANGER);
        f.createInstance(IOpenFactory.ReleaseId(3, 0, 1), "gas", init);
        // round 3r T4 (R1: no owner word in the record, no owner list, no `factoryInfo().ownerUA`):
        // 227,583 / 1,523,880 ->
        // 188,761 / 1,328,040 (state -2 x 97,920)
        // Fable D P3-1 (the `creating()` staticcall in `initialize`): regular 188,761 -> 189,561
        // CTR-CHAT-0023 (the `sigStore` argument and its check): regular 189,561 -> 189,995
        // public wraps A1 (PWR-0018: the creation engine in OpenFactoryLib, one DELEGATECALL more): regular 189,995 -> 194,933
        _row("createInstance PqChat", 194_933, 1_328_040);
    }
}
