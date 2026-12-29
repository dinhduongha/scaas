// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {UAKinds} from "../ua/UAKinds.sol";
import {IPqChat} from "./IPqChat.sol";
import {PqChatTypes} from "./PqChatTypes.sol";
import {PqChatCore} from "./PqChatCore.sol";
import {IUARegistry} from "../ua/IUARegistry.sol";
import {SSTORE2} from "../common/SSTORE2.sol";

/// @title `PqChatTree`: the body module of `PqChat`'s TreeKEM mode (`groupMode = 1`, CTR-CHAT-0026, owner 2026-11-23: a new
///        DELEGATECALL body module), PqChat's entries over the shared tree of `PqGroupTree` (reached through `PqChatCore`).
/// @notice `PqChat` runs the mode-0 part of `createSession` (lists, keys, creator, signature, nonce, the record) and then
///         `treeCreate` here with its calldata; it forwards `addWraps` of a tree session. In the clone's context, so it reads
///         PqChat's state and env through the hooks; called directly it has no env (`PqChatEnv`). No `this`, `msg.sender`
///         unused, no guard of its own (`PqChat` holds none), its return and revert data forwarded verbatim. Plan
///         2026-11-23-pqchat-treekem T3a (the cold tree written with the wraps) and T3b (`commit`, its pieces, completion,
///         `postMessage`; `treeLeave` and `treeRemove` moved to `PqChatTreeMembers`, owner 2026-11-24); the checks and the tree writes are `PqGroupTree`'s. **UNAUDITED.**
contract PqChatTree is PqChatCore {
    uint256 internal constant PATH_PAGE = PqChatTypes.PATH_PAGE;

    /// @notice The factory whose `PqChat` releases name this module (checked by the release's constructor).
    address public immutable FACTORY;

    constructor(address factory_) {
        FACTORY = factory_;
    }

    /// @notice The creation step of a tree session (spec §8), after `PqChat.createSession` checked and stored the record
    ///         under the same arguments: an `sstore2` home (C1), this instance the home (C4), the caps (C10, C24); `treeId`,
    ///         `used`, `leaves` and the admin list written; the creator alone joins `sessionsOf` (C34); then the wraps.
    function treeCreate(IPqChat.PqChatSession calldata s, IPqChat.Wrap[] calldata wraps, IUARegistry.UASig calldata)
        external
        returns (bytes32 sid)
    {
        (IUARegistry reg, uint256 limit,) = _env();
        if (_s().sigStore != SIG_SSTORE2) revert IPqChat.PqChatTreeSigStore();
        sid = PqChatTypes.sessionId(s.creator, s.nonce);
        Epoch storage ep = _s().epochs[sid];
        if (!ep.home) revert IPqChat.PqChatTreeHome();
        if (s.sealedInfo.length > TREE_INFO_MAX) revert IPqChat.PqChatShape();
        // ARCH-POS-0033: the size the record signs (512 or 1,024, `PqChat._checkSession`); mode 2 = mode 1 plus path-less Adds
        _treeOpen(
            sid,
            PqChatTypes.hashSession(s),
            s.members.length,
            s.admins,
            TreeOpts(s.treeLeaves, s.pathRefreshBound, s.groupMode == 2)
        );
        _treeSigner(reg, _tree(sid), s.creator);
        _s().sessions[s.creator].push(sid);
        _treeListed(sid, s.creator);
        _landTree(reg, sid, ep, 0, wraps, s.members, s.wrapHashes, limit);
    }

    /// @notice `PqChat.addWraps` of a tree session: the wraps of epoch 0 with their leaves (C15), or a commit's Welcome wraps
    ///         (`wraps[i]` names `adds[i]`).
    function addWraps(bytes32 epochId, uint32 first, IPqChat.Wrap[] calldata wraps) external {
        (IUARegistry reg, uint256 limit,) = _env();
        Epoch storage ep = _known(epochId);
        if (ep.epoch == 0) {
            (IPqChat.PqChatSession memory s,) = abi.decode(_get(ep.record), (IPqChat.PqChatSession, bytes32));
            _landTree(reg, epochId, ep, first, wraps, s.members, s.wrapHashes, limit);
            return;
        }
        IPqChat.PqChatCommit memory c = _staging(epochId, ep);
        _landWelcome(epochId, ep, c, first, wraps, limit);
        _done(reg, epochId, ep, c);
    }

    // ------------------------------------------------------------------ commit (spec §8)

    /// @notice A tree epoch (spec §6, §8): accepted when everything public about it holds on the head (R12), then the pieces
    ///         it carries; it completes here when it carries all, or has none.
    function commit(
        IPqChat.PqChatCommit calldata c,
        uint32[] calldata ctTargets,
        bytes32[] calldata ctHashes,
        bytes[] calldata nodeKeys,
        IPqChat.PathCt[] calldata cts,
        IPqChat.Wrap[] calldata wraps,
        IUARegistry.UASig calldata sig
    ) external returns (bytes32 eid) {
        eid = _accept(c, sig);
        _landFirst(eid, c, ctTargets, ctHashes, nodeKeys);
        _landRest(eid, c, cts, wraps);
    }

    /// @dev `commit`'s list (one page) and node keys, each whole or absent.
    function _landFirst(
        bytes32 eid,
        IPqChat.PqChatCommit calldata c,
        uint32[] calldata ctTargets,
        bytes32[] calldata ctHashes,
        bytes[] calldata nodeKeys
    ) internal {
        Epoch storage ep = _s().epochs[eid];
        if (ctTargets.length != 0 || ctHashes.length != 0) {
            // the whole list as one page (at most `PATH_PAGE` entries; a longer list lands by `addPathList`)
            bytes32[] memory one = new bytes32[](1);
            one[0] = PqChatTypes.hashPathList(ctTargets, ctHashes);
            _landPage(eid, ep, c.ctCount, c.ctListHash, 0, one, ctTargets, ctHashes);
        }
        if (nodeKeys.length != 0) _landKeys(eid, ep, c.nodeKeyHashes, nodeKeys);
    }

    /// @dev `commit`'s first chunks of ciphertexts and wraps, then the completion when nothing is missing.
    function _landRest(
        bytes32 eid,
        IPqChat.PqChatCommit calldata c,
        IPqChat.PathCt[] calldata cts,
        IPqChat.Wrap[] calldata wraps
    ) internal {
        (IUARegistry reg, uint256 limit,) = _env();
        Epoch storage ep = _s().epochs[eid];
        (IPqChat.PqChatCommit memory m,) = abi.decode(_get(ep.record), (IPqChat.PqChatCommit, bytes32));
        if (cts.length != 0) _landCts(eid, ep, m.ctCount, 0, cts, limit);
        if (wraps.length != 0) _landWelcome(eid, ep, m, 0, wraps, limit);
        _done(reg, eid, ep, m);
    }

    /// @notice Page `page` of a staged commit's list (C14, ARCH-POS-0033): in order, once, `pageHashes` hashing to the signed
    ///         `ctListHash` and the page to `pageHashes[page]`.
    function addPathList(
        bytes32 epochId,
        uint32 page,
        bytes32[] calldata pageHashes,
        uint32[] calldata ctTargets,
        bytes32[] calldata ctHashes
    ) external {
        (IUARegistry reg,,) = _env();
        Epoch storage ep = _known(epochId);
        IPqChat.PqChatCommit memory c = _staging(epochId, ep);
        _landPage(epochId, ep, c.ctCount, c.ctListHash, page, pageHashes, ctTargets, ctHashes);
        _done(reg, epochId, ep, c);
    }

    /// @notice The node keys of a staged commit, whole, once.
    function addPathKeys(bytes32 epochId, bytes[] calldata nodeKeys) external {
        (IUARegistry reg,,) = _env();
        Epoch storage ep = _known(epochId);
        IPqChat.PqChatCommit memory c = _staging(epochId, ep);
        _landKeys(epochId, ep, c.nodeKeyHashes, nodeKeys);
        _done(reg, epochId, ep, c);
    }

    /// @notice Ciphertexts `firstCt..` of a staged commit, after its list.
    function addPath(bytes32 epochId, uint32 firstCt, IPqChat.PathCt[] calldata cts) external {
        (IUARegistry reg, uint256 limit,) = _env();
        Epoch storage ep = _known(epochId);
        IPqChat.PqChatCommit memory c = _staging(epochId, ep);
        _landCts(epochId, ep, c.ctCount, firstCt, cts, limit);
        _done(reg, epochId, ep, c);
    }

    /// @dev The acceptance of spec §8: the session's tree and home (C16), the head (`_parentOf`, its tree hash: C31), the
    ///      signature and the nonce, the record's shapes (C24), the tree of the commit in memory (`_treeCheck`); then the
    ///      record with its signature in state, `wraps` = pieces + 1 (C20), the expected targets' hash.
    function _accept(IPqChat.PqChatCommit calldata c, IUARegistry.UASig calldata sig) internal returns (bytes32 eid) {
        (IUARegistry reg, uint256 limit,) = _env();
        Tree storage t = _treeOf(c.sessionId);
        if (c.treeId != t.treeId) revert IPqChat.PqChatTreeHome();
        _treeSigner(reg, t, c.author);
        _parentOf(c.parentEpochId, c.sessionId, c.epoch);
        bytes32 stored = _treeHash(reg, t);
        if (c.parentTreeHash != stored) revert IPqChat.PqChatTreeParent(stored);
        _auth(reg, c.author, PqChatTypes.hashCommit(c), sig);
        _useNonce(PqChatTypes.scopeEpoch(c.sessionId, c.author), c.nonce);
        if (
            c.wrapHashes.length != c.adds.length || c.sealedInfo.length == 0 || c.sealedInfo.length > TREE_INFO_MAX
                || (c.ctCount == 0 && c.ctListHash != EMPTY_PATH_LIST)
        ) revert IPqChat.PqChatShape();
        bytes memory b = _blob(abi.encode(c), sig);
        (IPqChat.PqChatCommit memory m,) = abi.decode(b, (IPqChat.PqChatCommit, bytes32));
        Walk memory w = _treeCheck(reg, c.sessionId, _delta(m), false);
        eid = PqChatTypes.epochId(c.sessionId, c.author, c.nonce);
        Epoch storage ep = _s().epochs[eid];
        (ep.sessionId, ep.parent, ep.epoch) = (c.sessionId, c.parentEpochId, c.epoch);
        ep.record = _put(b, limit);
        ep.wraps = uint32((c.ctCount == 0 ? 0 : 2 + uint256(c.ctCount)) + c.adds.length + 1);
        // no targets hash when there is no list to land (the path-less delta §5.1 item 5: `_landPage` refuses `ctCount` 0)
        if (c.ctCount != 0) _staged(eid).targetsHash = keccak256(_pack4(w.targets));
        emit IPqChat.PqChatEpochAdded(c.sessionId, eid, c.parentEpochId, c.epoch, c.author);
    }

    /// @dev The `ctListHash` of `ctCount` 0 (codex-r2-14; ARCH-POS-0033: no page), pinned against the vectors'
    ///      `digests.emptyPathList`.
    bytes32 internal constant EMPTY_PATH_LIST = keccak256("");

    function _delta(IPqChat.PqChatCommit memory c) internal pure returns (Delta memory d) {
        (d.author, d.leaf, d.keyId, d.leaves, d.epoch) = (c.author, c.leaf, c.keyId, c.leaves, c.epoch);
        (d.admins, d.removes, d.adds) = (c.admins, c.removes, c.adds);
        (d.nodeKeyHashes, d.ctCount, d.treeHash, d.pathless) = (c.nodeKeyHashes, c.ctCount, c.treeHash, c.pathless);
    }

    /// @dev The record of a staged tree epoch whose slot is still free (`PqChatEpochTaken`).
    function _staging(bytes32 epochId, Epoch storage ep) internal view returns (IPqChat.PqChatCommit memory c) {
        if (!_isTree(ep.sessionId)) revert IPqChat.PqChatModeEntry(0);
        if (ep.epoch == 0) revert IPqChat.PqChatUnknown(epochId); // A-3: epoch 0 has no commit and no pieces but its wraps
        _slotFree(ep, epochId);
        (c,) = abi.decode(_get(ep.record), (IPqChat.PqChatCommit, bytes32));
    }

    // ------------------------------------------------------------------ the pieces (§7, §8)

    /// @dev Page `p` of the list (ARCH-POS-0033): the next in order, `pages` (one hash a page of `PATH_PAGE` entries, the last
    ///      fewer) hashing to the signed `ctListHash`, the page `PathList`-hashing to `pages[p]`; one blob of its targets
    ///      (4 B each) then its hashes. The last page lands the list: every page's targets the walk's.
    function _landPage(
        bytes32 eid,
        Epoch storage ep,
        uint256 n,
        bytes32 ctListHash,
        uint256 p,
        bytes32[] memory pages,
        uint32[] calldata ctTargets,
        bytes32[] calldata ctHashes
    ) internal {
        Staged storage g = _staged(eid);
        uint256 first = p * PATH_PAGE;
        uint256 k = first < n ? (n - first < PATH_PAGE ? n - first : PATH_PAGE) : 0; // 0: no such page (or `ctCount` 0)
        if (
            k == 0 || p != g.pages || pages.length != (n + PATH_PAGE - 1) / PATH_PAGE
                || keccak256(abi.encodePacked(pages)) != ctListHash || ctTargets.length != k || ctHashes.length != k
                || PqChatTypes.hashPathList(ctTargets, ctHashes) != pages[p]
        ) revert IPqChat.PqChatPathList(eid);
        g.pageAt[p] = SSTORE2.write(bytes.concat(_pack4(ctTargets), abi.encodePacked(ctHashes)));
        g.pages = uint32(p + 1);
        emit IPqChat.PqChatPath(eid, 1, uint32(first), uint32(k));
        if (first + k != n) return;
        bytes memory tb;
        for (uint256 q; q <= p; ++q) {
            address a = g.pageAt[q];
            tb = bytes.concat(tb, SSTORE2.read(a, 0, 4 * _entries(a)));
        }
        if (keccak256(tb) != g.targetsHash) revert IPqChat.PqChatTreeTargets(n);
        ++ep.landed;
    }

    /// @dev A page blob's entries (36 B each, after SSTORE2's leading byte).
    function _entries(address page) internal view returns (uint256) {
        return (page.code.length - 1) / 36;
    }

    /// @dev The node keys: one per signed hash, 1,601 B, admitted (C19); one blob.
    function _landKeys(bytes32 eid, Epoch storage ep, bytes32[] memory nodeKeyHashes, bytes[] calldata nodeKeys)
        internal
    {
        Staged storage g = _staged(eid);
        uint256 m = nodeKeyHashes.length;
        if (m == 0 || nodeKeys.length != m) revert IPqChat.PqChatShape();
        if (g.keys != address(0)) revert IPqChat.PqChatPathStored(eid, 0);
        bytes memory buf;
        for (uint256 k; k < m; ++k) {
            bytes calldata nk = nodeKeys[k];
            if (nk.length != KEM_PK || keccak256(nk) != nodeKeyHashes[k]) revert IPqChat.PqChatPathHash(eid, k);
            if (!UAKinds.kemAdmissible(nk)) revert IPqChat.PqChatKemKey(eid, uint64(k));
            buf = bytes.concat(buf, nk);
        }
        g.keys = SSTORE2.write(buf);
        ++ep.landed;
        emit IPqChat.PqChatPath(eid, 2, 0, uint32(m));
    }

    /// @dev Ciphertexts `first..` of the `count` of the list, each against its hash in its landed page, once; packed
    ///      1,648 B each, as many per blob as the chain's limit holds, one slot each.
    function _landCts(
        bytes32 eid,
        Epoch storage ep,
        uint256 count,
        uint256 first,
        IPqChat.PathCt[] calldata cts,
        uint256 limit
    ) internal {
        uint256 pages = _staged(eid).pages;
        if (pages == 0) revert IPqChat.PqChatPathList(eid);
        uint256 n = cts.length;
        if (n == 0 || first + n > count) revert IPqChat.PqChatShape(); // C40: at least one; A-7: within the list
        // ARCH-POS-0033: a ciphertext lands once its page has
        if (first + n > (pages - 1) * PATH_PAGE + _entries(_staged(eid).pageAt[pages - 1])) {
            revert IPqChat.PqChatPathList(eid);
        }
        uint256 per = (_codeCap(limit) - 1) / PATH_CT;
        for (uint256 j; j < n; j += per) {
            _ctBlob(eid, first, cts, j, n - j < per ? n : j + per);
        }
        ep.landed += uint32(n);
        emit IPqChat.PqChatPath(eid, 3, uint32(first), uint32(n));
    }

    /// @dev One blob of `cts[from..to)`, indices `first + from..`, each against its hash in its page, once.
    function _ctBlob(bytes32 eid, uint256 first, IPqChat.PathCt[] calldata cts, uint256 from, uint256 to) private {
        Staged storage g = _staged(eid);
        bytes memory buf = new bytes((to - from) * PATH_CT);
        for (uint256 q = from; q < to; ++q) {
            uint256 i = first + q;
            IPqChat.PathCt calldata ct = cts[q];
            if (
                ct.mlkemCt.length != MLKEM_CT || ct.sealedSecret.length != SEALED_KEY
                    || PqChatTypes.hashPathCt(ct) != _ctHash(g, i)
            ) revert IPqChat.PqChatPathHash(eid, i);
            if (g.ctAt[i] != 0) revert IPqChat.PqChatPathStored(eid, i);
            _packCt(buf, (q - from) * PATH_CT, ct);
        }
        uint256 ptr = uint160(SSTORE2.write(buf));
        for (uint256 q = from; q < to; ++q) {
            g.ctAt[first + q] = ptr | ((q - from) * PATH_CT) << 160;
        }
    }

    /// @dev The signed hash of ciphertext `i`, in its page's blob.
    function _ctHash(Staged storage g, uint256 i) private view returns (bytes32) {
        address a = g.pageAt[i / PATH_PAGE];
        return bytes32(SSTORE2.read(a, 4 * _entries(a) + 32 * (i % PATH_PAGE), 32));
    }

    function _packCt(bytes memory buf, uint256 off, IPqChat.PathCt calldata ct) private pure {
        bytes calldata a = ct.mlkemCt;
        bytes calldata b = ct.sealedSecret;
        bytes32 x = ct.x25519Eph;
        assembly ("memory-safe") {
            let q := add(add(buf, 32), off)
            calldatacopy(q, a.offset, 1568)
            mstore(add(q, 1568), x)
            calldatacopy(add(q, 1600), b.offset, 48)
        }
    }

    /// @dev Welcome wraps `first..` as mode 0's against `adds[i]` and `wrapHashes[i]`.
    function _landWelcome(
        bytes32 eid,
        Epoch storage ep,
        IPqChat.PqChatCommit memory c,
        uint256 first,
        IPqChat.Wrap[] calldata wraps,
        uint256 limit
    ) internal {
        IPqChat.MemberKey[] memory mk = new IPqChat.MemberKey[](c.adds.length);
        for (uint256 i; i < mk.length; ++i) {
            mk[i] = IPqChat.MemberKey(c.adds[i].ua, c.adds[i].keyId, c.adds[i].via);
        }
        _storeWraps(eid, ep, first, wraps, mk, c.wrapHashes, limit);
        ep.landed += uint32(wraps.length);
        emit IPqChat.PqChatWraps(eid, uint32(first), uint32(wraps.length));
    }

    /// @dev Completion (spec §8 steps 1-5), when every piece has landed: step 1 (a gone UA keeps no leaf, sits in no admin
    ///      list and authored nothing: `PqChatRemovedKept`) and the walk again on the same head, the tree writes, the new
    ///      UAs in `sessionsOf`, the slot, `epochsOf`, `landed == wraps`.
    function _done(IUARegistry reg, bytes32 eid, Epoch storage ep, IPqChat.PqChatCommit memory c) internal {
        if (ep.landed + 1 != ep.wraps) return;
        Delta memory d = _delta(c);
        Walk memory w = _treeCheck(reg, c.sessionId, d, true);
        _treeApply(c.sessionId, d, w, eid, _staged(eid).keys);
        ep.landed = ep.wraps;
        _s().childOf[ep.parent] = eid; // the slot (a tree session is at its home, C4)
        _s().chain[c.sessionId].push(eid); // `epochsOf`
        emit IPqChat.PqChatEpochComplete(eid);
    }

    // ------------------------------------------------------------------ messages (§9; `treeLeave`, `treeRemove`: PqChatTreeMembers)

    /// @dev The head of a tree session named by `epochId`: stored, of `sid`, complete, no child (C9, C20).
    function _head(bytes32 sid, bytes32 epochId) internal view returns (Epoch storage ep) {
        ep = _known(epochId);
        if (ep.sessionId != sid) revert IPqChat.PqChatUnknown(epochId);
        if (ep.landed != ep.wraps) revert IPqChat.PqChatIncomplete(epochId);
        bytes32 child = _s().childOf[epochId];
        if (child != 0) revert IPqChat.PqChatEpochTaken(epochId, child);
    }

    /// @notice `PqChat.postMessage` of a tree session: the sender a live member at the head.
    function postMessage(IPqChat.PqChatMessage calldata m, IUARegistry.UASig calldata sig)
        external
        returns (uint256 index)
    {
        (IUARegistry reg, uint256 limit,) = _env();
        _head(m.sessionId, m.epochId);
        if (!_treeMember(_tree(m.sessionId), m.sender)) revert IPqChat.PqChatNotMember(m.sender);
        index = _post(reg, limit, m, sig);
    }

    /// @dev Wraps `first..` of epoch 0 as mode 0's (`_land`); then leaf `i` = `members[i]` for each, its key admitted and not
    ///      live, and the UA in `sessionsOf` at its first key (C15, C34); at completion the genesis tree hash.
    function _landTree(
        IUARegistry reg,
        bytes32 sid,
        Epoch storage ep,
        uint256 first,
        IPqChat.Wrap[] calldata wraps,
        IPqChat.MemberKey[] memory members,
        bytes32[] memory hashes,
        uint256 limit
    ) internal {
        _storeWraps(sid, ep, first, wraps, members, hashes, limit); // `_land` without the flat completion (P48)
        uint32 landed = ep.landed + uint32(wraps.length);
        ep.landed = landed;
        bool complete = landed == ep.wraps && wraps.length != 0;
        for (uint256 j; j < wraps.length; ++j) {
            uint256 i = first + j;
            if (_treeSetLeaf(reg, sid, i, members[i].ua, members[i].keyId, 0, uint32(i))) {
                _s().sessions[members[i].ua].push(sid);
            }
        }
        emit IPqChat.PqChatWraps(sid, uint32(first), uint32(wraps.length));
        if (complete) {
            _treeGenesis(reg, sid, sid);
            emit IPqChat.PqChatEpochComplete(sid);
        }
    }

    function _fail(uint8 code, uint256 a, uint256 b) internal pure override {
        _chatFail(code, a, b);
    }
}
