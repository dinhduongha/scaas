// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PoseidonBls} from "./PoseidonBls.sol";
import {PlonkVerifierBls} from "./PlonkVerifierBls.sol";

/// @title RESEARCH ONLY, UNAUDITED, not product code: the pool state of grade Z-c (Zether note §4.3, PQZ note §4.2,
///        §4.3) reduced to what the withdraw pays for: the depth-32 Poseidon tree (frontier, leaves in state, the last 30
///        roots), the nullifier set, the context word and the PLONK verify. No value moves (the token legs are
///        Zether's own, measured in zether.md §19); no deposit proof (Z-a is sized in the note, not built).
contract ZetherPoolSpike {
    uint256 internal constant R = PoseidonBls.R;
    uint256 internal constant DEPTH = 32;
    uint256 internal constant ROOTS = 30;
    uint256 internal constant TAG_NODE = 5;

    uint256[DEPTH] internal frontier;
    uint256[DEPTH] internal zeros;
    uint256[ROOTS] public roots;
    uint256 public rootCount;
    uint256 public nextIndex;
    mapping(uint256 => uint256) public leaves;
    mapping(uint256 => bool) public spent;

    error UnknownRoot();
    error NullifierSpent();
    error NotAField();
    error BadProof();
    error TreeFull();

    event Withdrawn(uint256 indexed nullifier, address recipient, uint64 w, address relayer, uint64 fee);

    constructor() {
        uint256 z;
        for (uint256 i; i < DEPTH; ++i) {
            zeros[i] = z;
            z = PoseidonBls.hash2(TAG_NODE, z, z);
        }
        _pushRoot(z);
    }

    function deposit(uint256 leaf) external {
        if (leaf >= R) revert NotAField();
        _insert(leaf);
    }

    function knownRoot(uint256 root) public view returns (bool) {
        uint256 n = rootCount < ROOTS ? rootCount : ROOTS;
        for (uint256 i; i < n; ++i) {
            if (roots[i] == root) return true;
        }
        return false;
    }

    /// The context word: `uint256(keccak256(abi.encode(recipient, w, relayer, fee))) mod r`.
    function ctxOf(address recipient, uint64 w, address relayer, uint64 fee) public pure returns (uint256) {
        return uint256(keccak256(abi.encode(recipient, w, relayer, fee))) % R;
    }

    function withdraw(
        uint256 root,
        uint256 nullifier,
        uint256 changeLeaf,
        address recipient,
        uint64 w,
        address relayer,
        uint64 fee,
        bytes calldata proof
    ) external {
        if (!knownRoot(root)) revert UnknownRoot();
        if (spent[nullifier]) revert NullifierSpent();
        uint256[6] memory pi =
            [root, nullifier, changeLeaf, uint256(w), uint256(fee), ctxOf(recipient, w, relayer, fee)];
        if (!PlonkVerifierBls.verify(pi, proof)) revert BadProof();
        spent[nullifier] = true;
        _insert(changeLeaf);
        emit Withdrawn(nullifier, recipient, w, relayer, fee);
    }

    function _insert(uint256 leaf) internal {
        uint256 idx = nextIndex;
        if (idx >> DEPTH != 0) revert TreeFull();
        leaves[idx] = leaf;
        nextIndex = idx + 1;
        uint256 cur = leaf;
        for (uint256 i; i < DEPTH; ++i) {
            if ((idx >> i) & 1 == 0) {
                frontier[i] = cur;
                cur = PoseidonBls.hash2(TAG_NODE, cur, zeros[i]);
            } else {
                cur = PoseidonBls.hash2(TAG_NODE, frontier[i], cur);
            }
        }
        _pushRoot(cur);
    }

    function _pushRoot(uint256 root) internal {
        roots[rootCount % ROOTS] = root;
        rootCount += 1;
    }
}
