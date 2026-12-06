// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {HashToCurve} from "../../common/HashToCurve.sol";
import {IZetherPool} from "./IZetherPool.sol";
import {IZetherPoolVerifier} from "./IZetherPoolVerifier.sol";
import {PoseidonBls} from "./PoseidonBls.sol";
import {ZetherPoolStore} from "./ZetherPoolStore.sol";
import {ZetherPoolTypes} from "./ZetherPoolTypes.sol";

/// @title The Zether pool's body (anonymity contract spec §4, §5). So far: the note tree and the association tree
///        (ZAP-7, ZAP-12, ZAP-25's rewrite rule; one `PoseidonBls` call per tree update) and the derivations (ZAP-5,
///        ZAP-6, ZAP-24), internal. UNAUDITED.
library ZetherPoolLib {
    uint256 internal constant DEPTH = 32;
    uint256 internal constant WINDOW = 30; // the last roots kept per tree (ZAP-7, ZAP-12)

    /// ZAP-3, ZAP-7, ZAP-12: the empty note root in the window from creation; under `CHAIN_DERIVED` the empty
    /// association root too.
    function _initTrees(bool association) internal {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        bytes32 empty = bytes32(PoseidonBls.zero(DEPTH));
        _pushRoot(l, empty);
        if (association) (l.assocRoots[0], l.assocWindow) = (empty, 1);
    }

    /// ZAP-7: appends `leaf` (`< r`, `NotAField`) at `nextIndex` (`TreeFull` at `2^32`, ZAP-69), keeps it in
    /// `leaves`, and pushes the new root.
    function _insert(bytes32 leaf) internal returns (uint32 index) {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        uint256 i = l.nextIndex;
        bytes32 root = _append(l.frontier, leaf, i);
        l.leaves[i] = leaf;
        l.nextIndex = uint64(i + 1);
        _pushRoot(l, root);
        return uint32(i);
    }

    /// ZAP-7: one of the last `min(rootCount, 30)` note roots pushed; a slot never written is never known.
    function _rootKnown(bytes32 root) internal view returns (bool) {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        return _inWindow(l.roots, l.rootCount, root);
    }

    /// ZAP-12: the association leaf `hash2(ASSOC, label, 0)` at the label's position, the last of `depositLabels`
    /// (the caller has pushed it), and its root pushed into the association window.
    function _assocInsert(bytes32 label) internal {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        bytes32 leaf = bytes32(PoseidonBls.hash2(PoseidonBls.ASSOC, uint256(label), 0));
        bytes32 root = _append(l.assocFrontier, leaf, l.depositLabels.length - 1);
        uint32 w = l.assocWindow;
        (l.assocRoots[w % WINDOW], l.assocWindow) = (root, w + 1);
    }

    /// ZAP-12: one of the association roots pushed since the last restart (at most 30).
    function _assocRootKnown(bytes32 root) internal view returns (bool) {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        return _inWindow(l.assocRoots, l.assocWindow, root);
    }

    /// ZAP-25: sets the association leaf of `label` at position `i` to 0. `siblings` lead from that leaf to the
    /// current association root (`AssociationPathStale`, nothing written); the frontier entry at level `ℓ` is rewritten
    /// with the new path's node exactly when it holds that node, `(i >> ℓ) == (((assocNext − 1) >> ℓ) & ~1)`; the
    /// window restarts with the new root alone (`assocEpoch + 1`).
    function _assocZero(uint32 i, bytes32 label, bytes32[32] calldata siblings) internal returns (bytes32 root) {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        uint256[32] memory s;
        for (uint256 h; h < DEPTH; ++h) {
            s[h] = uint256(siblings[h]);
        }
        uint256 leaf = PoseidonBls.hash2(PoseidonBls.ASSOC, uint256(label), 0);
        (uint256 old,) = PoseidonBls.rootOf(leaf, i, s);
        uint32 w = l.assocWindow;
        if (w == 0 || bytes32(old) != l.assocRoots[(w - 1) % WINDOW]) revert IZetherPool.AssociationPathStale();
        (uint256 r, uint256[32] memory nodes) = PoseidonBls.rootOf(0, i, s);
        uint256 last = l.depositLabels.length - 1;
        for (uint256 h; h < DEPTH; ++h) {
            if ((uint256(i) >> h) == ((last >> h) & ~uint256(1))) l.assocFrontier[h] = bytes32(nodes[h]);
        }
        root = bytes32(r);
        (l.assocRoots[0], l.assocWindow) = (root, 1);
        ++l.assocEpoch;
    }

    /// ZAP-5: `H_pool = hash_to_curve(chainUid ‖ token(20), DST)`, a 128-byte EIP-2537 G1 nobody knows the log of.
    function _sinkKey(bytes32 chainUid, address token) internal view returns (bytes memory) {
        return HashToCurve.hashToG1(abi.encodePacked(chainUid, token), ZetherPoolTypes.SINK_DST);
    }

    /// ZAP-6: `keccak256(abi.encode(POOL_ID_TAG, chainUid, token)) >> 34`, 222 bits (`index + 2^32·poolId < r`).
    function _poolId(bytes32 chainUid, address token) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(ZetherPoolTypes.POOL_ID_TAG, chainUid, token))) >> 34;
    }

    /// ZAP-24: the contract's label, `keccak256(abi.encode(LABEL_TAG, chainUid, token, depositor, source, nonce)) mod
    /// r`; `source` 1 hidden, 2 public; `nonce` the transfer's `sendCounter` (hidden) or `poolNonce` (public).
    function _label(bytes32 chainUid, address token, bytes32 depositor, uint8 source, uint64 nonce)
        internal
        pure
        returns (bytes32)
    {
        return bytes32(
            uint256(keccak256(abi.encode(ZetherPoolTypes.LABEL_TAG, chainUid, token, depositor, source, nonce)))
                % ZetherPoolTypes.R
        );
    }

    // ------------------------------------------------------------------ keys (ZAP-9)

    /// A withdraw's `circuitId`: `8 hidden + 4 ragequitMode + 2 association + auditorLink`, association 1 under
    /// `CHAIN_DERIVED` or `NAMED_ASP`.
    function _withdrawId(bool hidden) internal view returns (uint8) {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        return (hidden ? 8 : 0) + 4 * l.ragequitMode + (l.associationMode != 0 ? 2 : 0) + (l.auditorLink ? 1 : 0);
    }

    /// A ragequit's `circuitId`: `16 + ragequitMode`.
    function _ragequitId() internal view returns (uint8) {
        return 16 + ZetherPoolStore.$().ragequitMode;
    }

    /// The deposit's `circuitId`: 18, CP-PLONK (circuit 19, LegoGroth16, is PLANNED).
    function _depositId() internal pure returns (uint8) {
        return 18;
    }

    /// The token's own check of its keys: `sha256` of the bytes the set serves against the set's pinned digest, never
    /// the key library's report (`PoolKeyDigest`).
    function _checkKeys(IZetherPoolVerifier set, uint8[4] memory ids) internal view {
        for (uint256 i; i < 4; ++i) {
            if (sha256(set.keyBytes(ids[i])) != set.POOL_KEY_DIGESTS(ids[i])) revert IZetherPool.PoolKeyDigest(ids[i]);
        }
    }

    /// `leaf` at `index` against `frontier`: only the right-level entries are read (a left level ignores its entry),
    /// only the left-level entries written.
    function _append(bytes32[32] storage frontier, bytes32 leaf, uint256 index) private returns (bytes32) {
        uint256[32] memory f;
        for (uint256 h; h < DEPTH; ++h) {
            if ((index >> h) & 1 == 1) f[h] = uint256(frontier[h]);
        }
        (uint256 root, uint256[32] memory next) = PoseidonBls.insert(uint256(leaf), index, f);
        for (uint256 h; h < DEPTH; ++h) {
            if ((index >> h) & 1 == 0) frontier[h] = bytes32(next[h]);
        }
        return bytes32(root);
    }

    function _pushRoot(ZetherPoolStore.Layout storage l, bytes32 root) private {
        uint64 n = l.rootCount;
        (l.roots[n % WINDOW], l.rootCount) = (root, n + 1);
    }

    function _inWindow(bytes32[30] storage ring, uint256 pushed, bytes32 root) private view returns (bool) {
        uint256 n = pushed < WINDOW ? pushed : WINDOW;
        for (uint256 k; k < n; ++k) {
            if (ring[k] == root) return true;
        }
        return false;
    }
}
