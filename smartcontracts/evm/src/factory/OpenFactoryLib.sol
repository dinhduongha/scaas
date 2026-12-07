// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IOpenFactory} from "./IOpenFactory.sol";
import {IAdmin} from "../governance/IAdmin.sol";
import {ChainUid} from "../common/ChainUid.sol";

/// @title `OpenFactoryLib`: `OpenFactory`'s router checks at `configureChain`, out of its runtime (the owner's split,
///        pre-approved 2026-11-24 and recorded 2026-11-25 in `decisions.md`'s CTR-GOV-0033 Change, used when the code review's
///        G-3 took the factory over its size line; size lever 1,
///        `docs/research/evm-size-levers.md` §4), and its genesis and reference-block checks (`checkChain`, moved by the
///        owner's lever of 2026-12-02 when the derived `chain_uid` took the factory over its ratchet).
/// @notice An external library: no storage, no `msg.sender`, no state change (`view`), so the call's context is the
///         factory's only for its errors, which pass back verbatim, and for the block it reads (`BLOCKHASH`,
///         `block.number`, `block.chainid`: a DELEGATECALL runs in the factory's transaction and block). The factory names
///         itself (`self`) rather than the library reading `address(this)`. Its errors are the factory's (`IOpenFactory`,
///         `IAdmin`). **UNAUDITED.**
library OpenFactoryLib {
    /// @dev EIP-2935's history contract, queried with a raw 32-byte block number (chain-neutral spec §3.1, Fable P3-2).
    address internal constant HISTORY = 0x0000F90827F1C53a10cb7A02335B175320002935;
    bytes4 private constant _CHAIN_UID = bytes4(keccak256("chainUid()"));
    bytes4 private constant _REGISTRY = bytes4(keccak256("registry()"));
    bytes4 private constant _CLONE_HASH = bytes4(keccak256("smartKeyCloneHash()"));
    bytes4 private constant _FACTORY = bytes4(keccak256("factory()"));

    /// @notice The router's code is the admin's hash `codeHash` (not 0, not `keccak256("")`), its `chainUid()` this
    ///         chain's, its `registry()` an account with code (0 included in "no code"), its `smartKeyCloneHash()` its
    ///         registry's, its `factory()` the factory `self` (CTR-GOV-0033, G-3: else G1 is off); a call that answers no
    ///         word fails closed.
    function checkRouter(address r, bytes32 codeHash, bytes32 chainUid_, address self) external view {
        if (codeHash == bytes32(0) || codeHash == keccak256("") || r.codehash != codeHash) {
            revert IOpenFactory.CodeHashMismatch(r, codeHash, r.codehash);
        }
        (bool okU, uint256 u) = _word(r, _CHAIN_UID);
        if (!okU || bytes32(u) != chainUid_) revert IAdmin.ChainUidMismatch(chainUid_, okU ? bytes32(u) : bytes32(0));
        (bool ok, uint256 w) = _word(r, _REGISTRY);
        address reg = address(uint160(w));
        if (!ok || w >> 160 != 0 || reg.code.length == 0) revert IOpenFactory.RouterRegistryInvalid(reg);
        (bool okR, uint256 a) = _word(r, _CLONE_HASH);
        (bool okG, uint256 b) = _word(reg, _CLONE_HASH);
        if (!okR || !okG || a != b) revert IOpenFactory.SmartKeyCloneHashMismatch(bytes32(a), bytes32(b));
        (bool okF, uint256 fw) = _word(r, _FACTORY);
        if (!okF || fw != uint256(uint160(self))) revert IOpenFactory.RouterFactoryMismatch(address(uint160(fw)));
    }

    /// @notice `configureChain`'s chain checks, in its order. The genesis: whenever the EVM proves it (`BLOCKHASH(0)`
    ///         within 256 blocks, else EIP-2935; no answer is nothing to compare), `chainUid_` must be its derived word for
    ///         `block.chainid` (`ChainUid.derive`, NET-ALL-0022), else `ChainUidNotGenesis(chainUid_, expected)`. A reference
    ///         block `refBlock ≠ 0` must have the hash `refHash` on this chain (no answer is a mismatch), which ties the
    ///         transaction to this chain against a sibling with the same chain id (Fable P1-1): `RefBlockMismatch`.
    function checkChain(bytes32 chainUid_, uint256 refBlock, bytes32 refHash) external view {
        bytes32 g = block.number <= 256 ? blockhash(0) : _history(0);
        if (g != bytes32(0)) {
            bytes32 want = ChainUid.derive(g, block.chainid);
            if (want != chainUid_) revert IOpenFactory.ChainUidNotGenesis(chainUid_, want);
        }
        if (refBlock != 0) {
            bytes32 a = blockhash(refBlock);
            if (a == bytes32(0)) a = _history(refBlock);
            if (a == bytes32(0) || a != refHash) revert IOpenFactory.RefBlockMismatch(refBlock, refHash, a);
        }
    }

    /// @dev EIP-2935's answer for block `n`: a revert or a return of another length is no answer (0).
    function _history(uint256 n) private view returns (bytes32 h) {
        (bool ok, bytes memory r) = HISTORY.staticcall(abi.encode(n));
        if (ok && r.length == 32) h = abi.decode(r, (bytes32));
    }

    /// @dev `target.sel()` as one word (`OpenFactory._word`'s copy): a revert or a return of another length is no answer.
    function _word(address target, bytes4 sel) private view returns (bool ok, uint256 w) {
        bytes memory ret;
        (ok, ret) = target.staticcall(abi.encodeWithSelector(sel));
        ok = ok && ret.length == 32;
        if (ok) w = abi.decode(ret, (uint256));
    }
}
