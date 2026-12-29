// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {UARegistry} from "../../src/ua/UARegistry.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {UAMemberKeysLib} from "../../src/ua/UAMemberKeysLib.sol";
import {UARegistryBase} from "./UARegistryBase.sol";
import {UACall} from "./UACall.sol";

/// The list of member keys (CTR-UA-0077; plan 2026-12-13-fndsa-multi-l01 Task 21) where L2 will put it: a registry generation
/// built from the registry's own code (`UARegistry`, its records and key blobs the registry's own), with the list's entries
/// beside them. The list's storage sits at a slot of its own (`UARegistry`'s `UAStore.Layout` is at slot 0); the library runs by
/// DELEGATECALL, so `address(this)` is the registry and its `predecessor()` the line's, as for the registry's other libraries.
/// `listInput` builds a whole `FNDSA_MULTI` input (CTR-PQZ-0052: `op ‖ count ‖ message ‖ keys ‖ proof`, the keys at byte 35) in
/// one memory region of `len` bytes and copies the keys into it in this frame: the region is expanded first (`expansion`),
/// then the copy is measured (`copy`). No precompile call: forge has none. UNAUDITED.
contract MemberKeysHarness is UARegistry {
    uint256 private constant _LISTS = 0x5ca0f02a11; // the list mapping's slot, far from `UAStore.Layout`'s 31

    constructor(bytes32 uid, address pred, KindConfig[] memory kinds)
        UARegistry(uid, pred, false, 12_000_000, 1 << 24, address(0), true, kinds)
    {}

    function _lists() private pure returns (mapping(bytes32 => UAMemberKeysLib.List) storage m) {
        assembly ("memory-safe") {
            m.slot := _LISTS
        }
    }

    function listJoin(bytes32 group, uint16[] calldata indexes, bytes32[] calldata uas) external {
        UAMemberKeysLib.join(_lists(), group, indexes, uas);
    }

    function listReplace(bytes32 group, uint16[] calldata indexes, bytes32[] calldata uas) external {
        UAMemberKeysLib.replace(_lists(), group, indexes, uas);
    }

    function listLeave(bytes32 group, uint16[] calldata indexes) external {
        UAMemberKeysLib.leave(_lists(), group, indexes);
    }

    function listPage(bytes32 group, uint256 p) external view returns (address) {
        return _lists()[group].pages[p];
    }

    function listLength(bytes32 group) external view returns (uint256) {
        return _lists()[group].length;
    }

    function listInput(bytes32 group, uint256[4] calldata bitmap, uint256 len)
        external
        view
        returns (bytes memory input, uint256 expansion, uint256 copy, uint256 count)
    {
        uint256[4] memory b = bitmap;
        uint256 g0 = gasleft();
        assembly ("memory-safe") {
            input := mload(0x40)
            mstore(input, len)
            mstore8(add(add(input, 31), len), 0) // the region's last byte: memory expanded over the whole input
            mstore(0x40, add(add(input, 32), and(add(len, 31), not(31))))
        }
        uint256 g1 = gasleft();
        uint256 dst;
        assembly ("memory-safe") {
            dst := add(input, 67) // 32 (the length word) + 35 (`op ‖ count ‖ message`)
        }
        count = UAMemberKeysLib.copyKeys(_lists()[group], b, dst);
        copy = g1 - gasleft();
        expansion = g0 - g1;
    }
}

/// Shared by the list's suites: the members' keys, the registry line, the reads of the list.
abstract contract MemberKeysBase is UARegistryBase {
    bytes32 internal constant G = keccak256("group");
    uint16 internal constant FN512 = UAKinds.FNDSA512;

    /// A distinct `fndsa512` key: `0x09 ‖ h`, its first two 14-bit coefficients from `salt` (each < 12,289), the last one 1 to 255
    /// (its last byte not 0: a copy one byte short shows), the rest 0.
    function _fk(uint256 salt) internal pure returns (bytes memory pk) {
        pk = new bytes(897);
        pk[0] = 0x09;
        uint256 v = ((salt % 12_289) << 14 | (salt / 12_289) % 12_289) << 4;
        pk[1] = bytes1(uint8(v >> 24));
        pk[2] = bytes1(uint8(v >> 16));
        pk[3] = bytes1(uint8(v >> 8));
        pk[4] = bytes1(uint8(v));
        pk[896] = bytes1(uint8(salt % 255 + 1));
    }

    function _kinds() internal view returns (UARegistry.KindConfig[] memory k) {
        k = new UARegistry.KindConfig[](3);
        k[0] = UARegistry.KindConfig(FN512, address(mock), 1_000_000, false, 0);
        k[1] = UARegistry.KindConfig(UAKinds.FNDSA1024, address(mock), 1_000_000, false, 0);
        k[2] = UARegistry.KindConfig(UAKinds.MLDSA65, address(mock), 1_000_000, false, 0);
    }

    function _noKinds() internal pure returns (UARegistry.KindConfig[] memory) {}

    /// A line of `depth` generations: generation 1 (`holder`) with `fndsa512`, `fndsa1024`, `mldsa65` and `msig`, the ones between
    /// with no kind, the harness the last. `depth` 1: the harness is generation 1 and holds the records itself.
    function _line(uint256 depth) internal returns (MemberKeysHarness h, UARegistry holder) {
        if (depth == 1) {
            h = new MemberKeysHarness(chainUidA, address(0), _kinds());
            return (h, h);
        }
        holder = new UARegistry(chainUidA, address(0), false, BUDGET, 1 << 24, address(0), true, _kinds());
        address p = address(holder);
        for (uint256 g = 2; g < depth; ++g) {
            p = address(new UARegistry(chainUidA, p, false, BUDGET, 1 << 24, address(0), true, _noKinds()));
        }
        h = new MemberKeysHarness(chainUidA, p, _noKinds());
        assertEq(h.generation(), depth);
    }

    function _member(UARegistry r, uint256 salt) internal returns (bytes32) {
        return _register(r, FN512, _fk(salt));
    }

    function _members(UARegistry r, uint256 from, uint256 n) internal returns (bytes32[] memory uas) {
        uas = new bytes32[](n);
        for (uint256 i; i < n; ++i) {
            uas[i] = _member(r, from + i);
        }
    }

    function _keyPtr(UARegistry holder, bytes32 ua) internal view returns (address) {
        (IUARegistry.Record memory r,) = holder.recordOf(ua);
        return r.keyPtr;
    }

    function _idx(uint256 from, uint256 n) internal pure returns (uint16[] memory x) {
        x = new uint16[](n);
        for (uint256 i; i < n; ++i) {
            x[i] = uint16(from + i);
        }
    }

    function _one(uint256 i) internal pure returns (uint16[] memory x) {
        x = new uint16[](1);
        x[0] = uint16(i);
    }

    function _two(uint256 i, uint256 j) internal pure returns (uint16[] memory x) {
        x = new uint16[](2);
        (x[0], x[1]) = (uint16(i), uint16(j));
    }

    function _u1(bytes32 a) internal pure returns (bytes32[] memory x) {
        x = new bytes32[](1);
        x[0] = a;
    }

    function _u2(bytes32 a, bytes32 b) internal pure returns (bytes32[] memory x) {
        x = new bytes32[](2);
        (x[0], x[1]) = (a, b);
    }

    function _slice(bytes32[] memory a, uint256 from, uint256 n) internal pure returns (bytes32[] memory x) {
        x = new bytes32[](n);
        for (uint256 i; i < n; ++i) {
            x[i] = a[from + i];
        }
    }

    /// Entry `i` as stored: the 20 bytes at `1 + 20·(i mod 128)` of its page's code, 0 past the code or without a page.
    function _entry(MemberKeysHarness h, uint256 i) internal view returns (address a) {
        address p = h.listPage(G, i >> 7);
        bytes memory c = p.code;
        uint256 o = 1 + 20 * (i & 127);
        if (c.length < o + 20) return address(0);
        assembly ("memory-safe") {
            a := shr(96, mload(add(add(c, 32), o)))
        }
    }

    /// The entries the page `p` holds (its code less the STOP byte, in 20-byte entries).
    function _pageEntries(MemberKeysHarness h, uint256 p) internal view returns (uint256) {
        uint256 n = h.listPage(G, p).code.length;
        return n == 0 ? 0 : (n - 1) / 20;
    }

    /// The eight page addresses, the length and the harness's nonce (an account it creates moves it).
    function _state(MemberKeysHarness h) internal view returns (bytes32) {
        address[8] memory p;
        for (uint256 i; i < 8; ++i) {
            p[i] = h.listPage(G, i);
        }
        return keccak256(abi.encode(p, h.listLength(G), vm.getNonce(address(h))));
    }

    function _bitmap(uint16[] memory idx) internal pure returns (uint256[4] memory b) {
        for (uint256 i; i < idx.length; ++i) {
            b[idx[i] >> 8] |= uint256(1) << (idx[i] & 255);
        }
    }

    function _full(uint256 n) internal pure returns (uint256[4] memory b) {
        return _bitmap(_idx(0, n));
    }

    /// The `FNDSA_MULTI` input length at `count` keys with a proof of `MAX_BODY` (CTR-PQZ-0052 `hi(count)`, revision 2026-12-15).
    function _hi(uint256 count) internal pure returns (uint256) {
        return 35 + 937 * count + 27 + 68_604;
    }

    /// `msig` of two EOA members (a UA of another kind).
    function _msig(UARegistry r) internal returns (bytes32) {
        Member[] memory m = new Member[](2);
        m[0] = Member(UAKinds.EVM_EOA, _pad(address(0xA11CE)), 1);
        m[1] = Member(UAKinds.EVM_EOA, _pad(address(0xB0B)), 1);
        return UACall.register(r, UAKinds.MSIG, _msigKey(1, m), _none(), "", "");
    }
}
