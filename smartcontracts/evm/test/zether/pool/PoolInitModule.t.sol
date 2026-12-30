// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {VmSafe} from "forge-std/Vm.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {IZetherToken} from "../../../src/zether/IZetherToken.sol";
import {IZetherPool} from "../../../src/zether/pool/IZetherPool.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {PoolFixture} from "./harness/PoolFixture.sol";

/// @notice The pool's part of a creation (ZAP-0002) called by module A itself, no longer inside `ZetherLib.init` (the second
///         auditor's room, plan 2026-12-27-second-auditor.md): every storage write and every refusal of a creation is the earlier
///         form's. This file ran on the tree before the move (e22927197), which gave the counts and digests below. UNAUDITED.
contract PoolInitModuleTest is PoolFixture {
    uint8[4] internal KINDS = [2, 3, 10, 11];
    uint256 internal constant TOKEN_FAULTS = 11;
    uint256 internal constant POOL_FAULTS = 11;
    uint256 internal saltN;

    function setUp() public {
        _poolStack();
    }

    /// A `CUSTOM` pool with every field its kind takes set, so that the pool part writes each of its words.
    function _full(uint8 k) internal view returns (IFactoryToken.ZetherPoolConfig memory z) {
        z.mode = 1;
        z.denominations = new uint64[](3);
        (z.denominations[0], z.denominations[1], z.denominations[2]) = (1, 5, 9);
        (z.ragequitMode, z.auditorLink) = (1, true);
        z.associationMode = k >= 10 ? 1 : 2;
        if (k < 10) z.aspUA = ZetherTypes.UA.unwrap(alice.ua);
    }

    function _good(uint8 k) internal returns (IFactoryToken.TokenConfig memory c) {
        aMode = uint8(ZetherTypes.AuditorMode.FULL);
        c = _pcfg(k, true, _full(k));
    }

    /// Fault `i` of the token's own fields (0: none), each refused before the pool's field is read, and its error.
    function _tokenFault(IFactoryToken.TokenConfig memory c, uint256 i) internal pure returns (bytes memory err) {
        err = abi.encodeWithSelector(IZetherToken.BadInit.selector);
        if (i == 1) c.conf.shieldScale = 0;
        if (i == 2) c.conf.maxShielded = 0;
        if (i == 3) c.conf.maxShielded = (1 << 54) + 1;
        if (i == 4) c.conf.confidentialFee = c.conf.maxShielded;
        if (i == 5) c.conf.minDecoyFee = c.conf.maxShielded;
        if (i == 6) c.conf.auditorKey = hex"01";
        if (i == 7) c.conf.shieldScale = type(uint256).max;
        if (i == 8) {
            c.conf.disclosureMode = 2;
            err = abi.encodeWithSelector(IZetherToken.BadDisclosureMode.selector, uint8(2));
        }
        if (i == 9) {
            c.conf.auditorMode = 3;
            err = abi.encodeWithSelector(IZetherToken.BadAuditorMode.selector, uint8(3));
        }
        if (i == 10) {
            (c.conf.auditorMode, c.conf.auditorKey) = (1, "");
            err = abi.encodeWithSelector(IZetherToken.BadAuditorMode.selector, uint8(1));
        }
        if (i == 11) {
            c.conf.proofStore = 1;
            err = abi.encodeWithSelector(IFactoryToken.ConfigFieldForOtherKind.selector, uint8(4));
        }
    }

    /// Fault `i` of the pool's field (0: none) and its error.
    function _poolFault(IFactoryToken.TokenConfig memory c, uint256 i) internal pure returns (bytes memory) {
        IFactoryToken.ZetherPoolConfig memory z = c.conf.zetherPool;
        uint8 f;
        if (i == 1) (z.mode, f) = (3, 1);
        if (i == 2) (z.mode, f) = (0, 2); // DEFAULT with a field set
        if (i == 3) (z.mode, f) = (2, 2); // OFF with a field set
        if (i == 4) (z.denominations[0], f) = (0, 2);
        if (i == 5) (z.ragequitMode, f) = (2, 3);
        if (i == 6) (z.associationMode, f) = (3, 5);
        if (i == 7) (z.associationMode, z.aspUA, f) = (0, bytes32(uint256(1)), 6);
        if (i == 8) (z.associationMode, z.aspUA, f) = (2, 0, 6);
        if (i == 9) (z.depositProofSystem, f) = (2, 7);
        if (i == 10) {
            z.depositProofSystem = 1;
            return abi.encodeWithSelector(IZetherPool.DepositProofSystemNotBuilt.selector);
        }
        if (i == 11) {
            c.conf.pqzPool.mode = 2;
            return abi.encodeWithSelector(IFactoryToken.ConfigFieldForOtherKind.selector, uint8(4));
        }
        return abi.encodeWithSelector(IFactoryToken.PoolConfigInvalid.selector, f);
    }

    /// Every token fault alone, every pool fault alone and every pair of them, on each kind: the token's own error first.
    function test_refusals_everyPair() public {
        for (uint256 n; n < 4; ++n) {
            uint8 k = KINDS[n];
            uint64 v = _release(k, SET_OK);
            for (uint256 i; i <= TOKEN_FAULTS; ++i) {
                for (uint256 j; j <= POOL_FAULTS; ++j) {
                    IFactoryToken.TokenConfig memory c = _good(k);
                    bytes memory pool = _poolFault(c, j);
                    bytes memory want = _tokenFault(c, i);
                    if (i == 0) want = pool;
                    if (i != 0 || j != 0) vm.expectRevert(want);
                    address t = factory.createToken(IOpenFactory.TokenKind(k), v, abi.encode(c), bytes32(++saltN));
                    if (i == 0 && j == 0) assertTrue(IZetherPool(t).poolOn(), "the control");
                }
            }
        }
    }

    /// Every storage write of a creation with a pool, in slot, value and order, on each kind.
    function test_writes_equalTheEarlierForm() public {
        // measured on the tree before the move
        uint256[4] memory count = [uint256(38), 49, 43, 54];
        bytes32[4] memory digest = [
            bytes32(0xacdd6c7d4cc73383962b3c9256dd9858a4f073b320cedceda2b5267ce46a0fc2),
            0x26062baddd6fee095e7c32dc1e6ca13b322e95354a612af6410bdbee5f0af9d5,
            0xea6b40bf48d28542c284a90e7784ed3d6829ffadf74ca52225b13659e3c9c43e,
            0x6be98c4121b4af672eaaa11d2f5406d078071bf4066fa8a215e41a0052773cff
        ];
        uint256[4] memory c;
        bytes32[4] memory d;
        for (uint256 n; n < 4; ++n) {
            uint8 k = KINDS[n];
            uint64 v = _release(k, SET_OK);
            bytes memory args = abi.encode(_good(k));
            vm.startStateDiffRecording();
            address t = factory.createToken(IOpenFactory.TokenKind(k), v, args, bytes32(uint256(k)));
            (c[n], d[n]) = _writes(vm.stopAndReturnStateDiff(), t);
            emit log_named_uint("writes", c[n]);
            emit log_named_bytes32("digest", d[n]);
        }
        for (uint256 n; n < 4; ++n) {
            assertEq(c[n], count[n], "the number of writes");
            assertEq(d[n], digest[n], "slot, value and order");
        }
    }

    function _writes(VmSafe.AccountAccess[] memory acc, address t) internal pure returns (uint256 n, bytes32 d) {
        for (uint256 i; i < acc.length; ++i) {
            for (uint256 j; j < acc[i].storageAccesses.length; ++j) {
                VmSafe.StorageAccess memory s = acc[i].storageAccesses[j];
                if (!s.isWrite || s.reverted || s.account != t) continue;
                ++n;
                d = keccak256(abi.encode(d, s.slot, s.newValue));
            }
        }
    }
}
