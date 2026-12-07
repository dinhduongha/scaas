// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {stdJson} from "forge-std/StdJson.sol";
import {IPqChat} from "../../src/pqchat/IPqChat.sol";
import {PqChatTypes} from "../../src/pqchat/PqChatTypes.sol";
import {PqTopicsBase} from "./PqTopicsBase.sol";

/// Plan 3c T85: `PqChat`'s storage is the ERC-7201 namespace `scaas.pqchat` only (no plain slot: `test/v2/layout/PqChat.json`
/// is empty), each field at its pinned slot inside it, read with `vm.load` after a write through the entries.
contract PqChatLayoutTest is PqTopicsBase {
    using stdJson for string;

    function _root() internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(uint256(keccak256("scaas.pqchat")) - 1))) & ~uint256(0xff);
    }

    function test_storageLayoutIsPinned() public view {
        string memory art =
            vm.readFile(string.concat("./", vm.envOr("FOUNDRY_OUT", string("out")), "/PqChat.sol/PqChat.json"));
        string memory pin = vm.readFile("./test/v2/layout/PqChat.json");
        assertEq(pin.readStringArray(".labels").length, 0);
        assertFalse(vm.keyExistsJson(art, ".storageLayout.storage[0]"), "no plain slot");
        string memory mod = vm.readFile(
            string.concat("./", vm.envOr("FOUNDRY_OUT", string("out")), "/PqChatTopics.sol/PqChatTopics.json")
        );
        assertFalse(
            vm.keyExistsJson(mod, ".storageLayout.storage[0]"), "the body module: no plain slot either (CTR-TOK-30)"
        );
        string memory tree =
            vm.readFile(string.concat("./", vm.envOr("FOUNDRY_OUT", string("out")), "/PqChatTree.sol/PqChatTree.json"));
        assertFalse(vm.keyExistsJson(tree, ".storageLayout.storage[0]"), "the tree module: no plain slot (CTR-CHAT-26)");
        string memory views = vm.readFile(
            string.concat("./", vm.envOr("FOUNDRY_OUT", string("out")), "/PqChatTreeViews.sol/PqChatTreeViews.json")
        );
        assertFalse(vm.keyExistsJson(views, ".storageLayout.storage[0]"), "the views module: no plain slot (A-9)");
        string memory members = vm.readFile(
            string.concat("./", vm.envOr("FOUNDRY_OUT", string("out")), "/PqChatTreeMembers.sol/PqChatTreeMembers.json")
        );
        assertFalse(vm.keyExistsJson(members, ".storageLayout.storage[0]"), "the members module: no plain slot");
        assertEq(_root(), 0xc7b36804b17476e9a19a6ebc690cd7b9326d322c515fd7dc91373f9bc6dc3000);
    }

    function _at(uint256 slot) internal view returns (uint256) {
        return uint256(vm.load(address(chat), bytes32(slot)));
    }

    function _map(bytes32 key, uint256 slot) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(key, slot)));
    }

    /// The namespace's fields: owner +0, initialized +1 (byte 0) with sigStore (byte 1, CTR-CHAT-0023), epochs +2 (sessionId; record | epoch << 160 | wraps << 224;
    /// landed | home << 32; parent; wrapAt; left), childOf +3, nonces +4, messages +5, stored +6.
    function test_namespaceFieldsArePinned() public {
        uint256 r = _root();
        assertEq(bytes32(_at(r)), OWNER_UA);
        assertEq(_at(r + 1), 1 | 2 << 8, "initialized, sigStore sstore2");
        (IPqChat.PqChatSession memory s, IPqChat.Wrap[] memory w) = _session(3, 5, address(chat));
        bytes32 sid = _create(chat, s, _slice(w, 0, 2));
        uint256 e = _map(sid, r + 2);
        assertEq(bytes32(_at(e)), sid);
        uint256 packed = _at(e + 1);
        assertTrue(address(uint160(packed)).code.length > 0, "the record blob");
        assertEq(packed >> 160 & type(uint64).max, 0, "epoch 0");
        assertEq(packed >> 224, 3, "wraps");
        assertEq(_at(e + 2), 2 | 1 << 32, "landed 2, home");
        assertEq(_at(e + 3), 0, "no parent");
        uint256 w0 = _at(_map(bytes32(0), e + 4));
        assertTrue(address(uint160(w0)).code.length > 0 && w0 >> 160 == 0, "wrap 0 at offset 0");
        assertEq(_at(_map(bytes32(uint256(1)), e + 4)) >> 160, 1688, "wrap 1 at offset 1,688 of the same blob");
        uint256 nw = _map(bytes32(0), _map(PqChatTypes.scopeSession(s.creator), r + 4));
        assertEq(_at(nw), 1 << 5, "nonce 5");
    }

    /// UA-7 P48: `removed` packed after `home` in the epoch's slot +2 (bits 40..55), `removedOf` at +6, the namespace's
    /// `removals` at +21; the fields above keep their slots.
    function test_removalFieldsArePinned() public {
        uint256 r = _root();
        (IPqChat.PqChatSession memory s, IPqChat.Wrap[] memory w) = _session(3, 5, address(chat));
        bytes32 sid = _create(chat, s, w);
        IPqChat.PqChatRemove memory rm = IPqChat.PqChatRemove(sid, sid, 1, _list(ids[2]), ids[0], 7);
        chat.remove(rm, _sig(ids[0], h.remove(rm)));
        uint256 e = _map(sid, r + 2);
        assertEq(_at(e + 2), 3 | 1 << 32 | 1 << 40, "landed 3, home, removed 1");
        assertEq(_at(_map(ids[2], e + 6)), 1, "removedOf");
        assertEq(_at(_map(sid, r + 21)), 1, "removals: one record");
    }

    /// CTR-CHAT-0023: an `sstore2` instance's `leaves` list at +22, after `removals` (+21); the fields above keep their slots.
    function test_leaveRecordsArePinned() public {
        uint256 r = _root();
        (IPqChat.PqChatSession memory s, IPqChat.Wrap[] memory w) = _session(2, 5, address(chat));
        bytes32 sid = _create(chat, s, w);
        IPqChat.PqChatLeave memory l = IPqChat.PqChatLeave(sid, sid, ids[1], 3);
        chat.leave(l, _sig(ids[1], h.leave(l)));
        assertEq(_at(_map(sid, r + 22)), 1, "leaves: one record");
    }

    /// Round 3r R3 (spec 2026-11-10-admin-not-owner.md §4.4): the topic's `admin` at +0 of `topics[tid]` (+7) and the
    /// list `topicsByAdmin` at +14, the slots of `owner` and `topicsByOwner` before the rename (labels only).
    function test_topicAdminFieldsArePinned() public {
        uint256 r = _root();
        bytes32 tid = _newTopic(true);
        assertEq(bytes32(_at(_map(tid, r + 7))), ids[0], "Topic.admin at +0");
        uint256 l = _map(ids[0], r + 14);
        assertEq(_at(l), 1, "topicsByAdmin[admin]: one topic");
        assertEq(bytes32(_at(uint256(keccak256(abi.encode(l))))), tid, "topicsByAdmin[admin][0]");
    }

    /// CTR-CHAT-0029 (owner 2026-11-27, G1): `entries[id]` (+9) is one slot, record | depth << 160 | postedAt << 192 (was
    /// record | depth << 160, bits 192-255 free); each `versions[id]` element (+10) is one slot, record | editedAt << 160 (was
    /// the address alone, bits 160-255 free). No slot added.
    function test_entryTimesArePinned() public {
        uint256 r = _root();
        bytes32 tid = _newTopic(true);
        vm.warp(1_900_000_000);
        bytes32 p = _post(chat, tid, ids[0], 1, 0);
        bytes32 q = _post(chat, tid, ids[2], 1, p);
        uint256 e = _at(_map(q, r + 9));
        assertTrue(address(uint160(e)).code.length > 0, "the record blob");
        assertEq(e >> 160 & type(uint32).max, 1, "depth");
        assertEq(e >> 192, 1_900_000_000, "postedAt");
        assertEq(_at(_map(q, r + 9) + 1), 0, "no second slot");
        vm.warp(1_900_000_500);
        _edit(chat, _editRec(p, ids[0], 2, 2));
        uint256 l = _map(p, r + 10);
        assertEq(_at(l), 1, "versions[p]: one edit");
        uint256 v0 = _at(uint256(keccak256(abi.encode(l))));
        assertTrue(address(uint160(v0)).code.length > 0, "the edit's blob");
        assertEq(v0 >> 160, 1_900_000_500, "editedAt");
    }
}
