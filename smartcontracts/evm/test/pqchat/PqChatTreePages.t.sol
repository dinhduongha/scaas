// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IPqChat} from "../../src/pqchat/IPqChat.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {PqChatTypes} from "../../src/pqchat/PqChatTypes.sol";
import {PqChatTreeModel} from "./PqChatTreeModel.sol";

/// ARCH-POS-0033 (owner 2026-11-30, `a20fa55e8`): `addPathList` in pages. The signed `ctListHash` is `keccak256` of the page
/// hashes (pages of `PATH_PAGE` entries); each page lands at its position, in order, once, checked against its own hash,
/// so a wrong page is refused and the right one can still land; the commit takes the slot only when every page and piece
/// has landed; a commit with a page withheld stays void while another child takes the slot. A cold commit on a tree of
/// 132 keys (33 UAs x 4): 131 targets, two pages (128 + 3). **UNAUDITED.**
contract PqChatTreePagesTest is PqChatTreeModel {
    uint8 internal seedP = 40;

    /// `n` new UAs (sorted), each with KEM versions `1..keys`.
    function _people(uint256 n, uint64 keys) internal returns (bytes32[] memory u) {
        u = new bytes32[](n);
        for (uint256 i; i < n; ++i) {
            u[i] = _member(seedP++);
            for (uint64 v = 1; v <= keys; ++v) {
                _setKem(u[i], v, _variant("A", uint256(u[i]) + v));
            }
        }
        for (uint256 i = 1; i < n; ++i) {
            for (uint256 j = i; j > 0 && u[j - 1] > u[j]; --j) {
                (u[j - 1], u[j]) = (u[j], u[j - 1]);
            }
        }
    }

    /// A tree session of 33 UAs x 4 keys, `p[0]` its admin.
    function _big() internal returns (M memory m, bytes32[] memory p) {
        p = _people(33, 4);
        IPqChat.MemberKey[] memory mk = new IPqChat.MemberKey[](132);
        for (uint256 i; i < 33; ++i) {
            for (uint64 v = 1; v <= 4; ++v) {
                mk[i * 4 + v - 1] = _mk(p[i], v);
            }
        }
        m = _open(mk, _list(p[0]));
    }

    /// A cold commit by `leaf` with two pages, staged alone by a third party.
    function _staged2(M memory m, bytes32 admin, uint32 leaf) internal returns (Step memory st, M memory n) {
        (st, n) = _build(m, leaf, _noCh(), _list(admin));
        assertEq(st.c.ctCount, 131, "131 targets");
        assertEq(_pages(st.ctTargets, st.ctHashes).length, 2, "two pages");
        ++nonceN;
        vm.prank(STRANGER);
        _commitAlone(vchat, st);
    }

    function _sendPage(Step memory st, uint256 k) internal {
        (uint32[] memory t, bytes32[] memory h) = _page(st.ctTargets, st.ctHashes, k);
        vchat.addPathList(st.epochId, uint32(k), _pages(st.ctTargets, st.ctHashes), t, h);
    }

    function _sendCts(Step memory st, uint256 from, uint256 to) internal {
        for (uint256 i = from; i < to; i += 32) {
            uint256 e = i + 32 < to ? i + 32 : to;
            IPqChat.PathCt[] memory c = new IPqChat.PathCt[](e - i);
            for (uint256 j; j < c.length; ++j) {
                c[j] = st.cts[i + j];
            }
            vchat.addPath(st.epochId, uint32(i), c);
        }
    }

    function _err(bytes32 eid) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IPqChat.PqChatPathList.selector, eid);
    }

    /// Each page at its position against its own hash: out of order, a page with a wrong entry, the other page's bytes, a
    /// page list that does not hash to `ctListHash`, a repeat: each refused, and the right page lands after each.
    function test_aWrongPageIsRefusedAtItsPosition() public {
        (M memory m, bytes32[] memory p) = _big();
        (Step memory st, M memory n) = _staged2(m, p[0], 0);
        vm.startPrank(STRANGER);
        _page0Refusals(st);
        _page1Refusals(st);
        (uint32[] memory lt, bytes32[] memory lh) = vchat.pathListOf(st.epochId);
        assertEq(lh, st.ctHashes, "the whole list, read across its pages");
        for (uint256 i; i < lt.length; ++i) {
            assertEq(lt[i], st.ctTargets[i]);
        }
        vchat.addPathKeys(st.epochId, st.nodeKeys);
        _sendCts(st, 0, 131);
        vm.stopPrank();
        assertTrue(vchat.epochComplete(st.epochId), "complete");
        assertEq(_root(vchat, m.sid), _mRoot(n), "stored root is the model's");
    }

    function _page0Refusals(Step memory st) internal {
        bytes32 eid = st.epochId;
        bytes32[] memory pg = _pages(st.ctTargets, st.ctHashes);
        (uint32[] memory t0, bytes32[] memory h0) = _page(st.ctTargets, st.ctHashes, 0);
        (uint32[] memory t1, bytes32[] memory h1) = _page(st.ctTargets, st.ctHashes, 1);
        vm.expectRevert(_err(eid)); // page 1 before page 0
        vchat.addPathList(eid, 1, pg, t1, h1);
        vm.expectRevert(_err(eid)); // page 1's bytes at position 0
        vchat.addPathList(eid, 0, pg, t1, h1);
        h0[5] = keccak256("a wrong ciphertext hash");
        vm.expectRevert(_err(eid)); // one wrong entry
        vchat.addPathList(eid, 0, pg, t0, h0);
        h0[5] = st.ctHashes[5];
        bytes32[] memory lie = new bytes32[](2);
        (lie[0], lie[1]) = (pg[0], keccak256("another page 1"));
        vm.expectRevert(_err(eid)); // a page list that is not the signed one
        vchat.addPathList(eid, 0, lie, t0, h0);
        vchat.addPathList(eid, 0, pg, t0, h0);
        (uint32[] memory lt, bytes32[] memory lh) = vchat.pathListOf(eid);
        assertEq(lh, h0, "the landed page");
        assertEq(lt.length, 128);
        vm.expectRevert(_err(eid)); // page 0 again
        vchat.addPathList(eid, 0, pg, t0, h0);
    }

    function _page1Refusals(Step memory st) internal {
        bytes32[] memory pg = _pages(st.ctTargets, st.ctHashes);
        (uint32[] memory t1, bytes32[] memory h1) = _page(st.ctTargets, st.ctHashes, 1);
        h1[2] = keccak256("a wrong ciphertext hash");
        vm.expectRevert(_err(st.epochId));
        vchat.addPathList(st.epochId, 1, pg, t1, h1);
        assertFalse(vchat.epochComplete(st.epochId));
        _sendPage(st, 1);
    }

    /// The commit takes the slot only when every page and piece has landed: with page 1 missing, page 0's ciphertexts and the
    /// node keys landed leave it incomplete (the head unchanged) and page 1's ciphertexts are refused before their page;
    /// after page 1 it completes with its last ciphertext, not before.
    function test_aCommitTakesTheSlotOnlyWhenEveryPageLanded() public {
        (M memory m, bytes32[] memory p) = _big();
        (Step memory st,) = _staged2(m, p[0], 0);
        bytes32 eid = st.epochId;
        vm.startPrank(STRANGER);
        _sendPage(st, 0);
        vchat.addPathKeys(eid, st.nodeKeys);
        _sendCts(st, 0, 128);
        assertFalse(vchat.epochComplete(eid), "page 1 missing");
        assertEq(_head(vchat, m.sid), m.head, "the head unchanged");
        IPqChat.PathCt[] memory one = new IPqChat.PathCt[](1);
        one[0] = st.cts[128];
        vm.expectRevert(_err(eid)); // a ciphertext before its page
        vchat.addPath(eid, 128, one);
        _sendPage(st, 1);
        _sendCts(st, 128, 130);
        assertFalse(vchat.epochComplete(eid), "one ciphertext missing");
        _sendCts(st, 130, 131);
        vm.stopPrank();
        assertTrue(vchat.epochComplete(eid), "complete");
        assertEq(_head(vchat, m.sid), eid, "the slot taken");
    }

    /// A page withheld (the owner's accepted case, ARCH-POS-0033): the commit never takes the slot; another child of the same
    /// head completes and wins (its list of two pages refused inline in `commit`, then sent by pages); the withheld page then
    /// lands nowhere (`PqChatEpochTaken`).
    function test_aWithheldPageLeavesTheCommitVoid() public {
        (M memory m, bytes32[] memory p) = _big();
        (Step memory sb,) = _staged2(m, p[0], 0);
        vm.startPrank(STRANGER);
        _sendPage(sb, 0);
        vchat.addPathKeys(sb.epochId, sb.nodeKeys);
        vm.stopPrank();
        (Step memory se,) = _build(m, 4, _noCh(), _list(p[0]));
        ++nonceN;
        IUARegistry.UASig memory sg = _signC(se.c);
        vm.expectRevert(_err(se.epochId)); // a list of two pages inline in `commit`: one page at most
        vchat.commit(se.c, se.ctTargets, se.ctHashes, se.nodeKeys, se.cts, se.wraps, sg);
        _commitAlone(vchat, se);
        _addList(vchat, se.epochId, se.ctTargets, se.ctHashes);
        vchat.addPathKeys(se.epochId, se.nodeKeys);
        _sendCts(se, 0, 131);
        assertEq(_head(vchat, m.sid), se.epochId, "the other child wins");
        vm.expectRevert(abi.encodeWithSelector(IPqChat.PqChatEpochTaken.selector, m.head, se.epochId));
        _sendPage(sb, 1);
        assertFalse(vchat.epochComplete(sb.epochId), "void");
    }

    /// The pages are `PATH_PAGE` entries each (the last fewer), so a signed page list of another shape never lands: a third
    /// hash after the two pages, or pages cut at 100 (each refused at page 0, even with the signed list's own hashes).
    function test_aPageListOfAnotherShapeIsRefused() public {
        (M memory m, bytes32[] memory p) = _big();
        (Step memory st,) = _build(m, 0, _noCh(), _list(p[0]));
        bytes32[] memory pg = _pages(st.ctTargets, st.ctHashes);
        bytes32[] memory three = new bytes32[](3);
        (three[0], three[1], three[2]) = (pg[0], pg[1], keccak256("a third page"));
        (uint32[] memory t0, bytes32[] memory h0) = _page(st.ctTargets, st.ctHashes, 0);
        st.c.ctListHash = keccak256(abi.encodePacked(three));
        ++nonceN;
        _commitAlone(vchat, st);
        vm.expectRevert(_err(st.epochId));
        vchat.addPathList(st.epochId, 0, three, t0, h0);
        // pages of 100: the signed hashes are of 100 entries, then 31
        (st,) = _build(m, 0, _noCh(), _list(p[0]));
        (uint32[] memory a, bytes32[] memory ah) = (new uint32[](100), new bytes32[](100));
        for (uint256 i; i < 100; ++i) {
            (a[i], ah[i]) = (st.ctTargets[i], st.ctHashes[i]);
        }
        bytes32[] memory cut = new bytes32[](2);
        cut[0] = th2.pathPage(a, ah);
        cut[1] = keccak256("entries 100..130");
        st.c.ctListHash = keccak256(abi.encodePacked(cut));
        ++nonceN;
        _commitAlone(vchat, st);
        vm.expectRevert(_err(st.epochId));
        vchat.addPathList(st.epochId, 0, cut, a, ah);
    }

    /// `PATH_PAGE` and the pages of a list as `PqChatTypes` computes them (the harness) and as the tests do.
    function test_pageHashesMatchTheLibrary() public view {
        uint32[] memory t = new uint32[](300);
        bytes32[] memory h = new bytes32[](300);
        for (uint256 i; i < 300; ++i) {
            (t[i], h[i]) = (uint32(2 * i + 1), keccak256(abi.encode(i)));
        }
        bytes32[] memory pg = _pages(t, h);
        assertEq(PqChatTypes.PATH_PAGE, 128);
        assertEq(th2.pathPages(t, h), pg);
        assertEq(th2.pathList(t, h), keccak256(abi.encodePacked(pg)));
        (uint32[] memory t2, bytes32[] memory h2) = _page(t, h, 2);
        assertEq(t2.length, 44);
        assertEq(th2.pathPage(t2, h2), pg[2]);
    }
}
