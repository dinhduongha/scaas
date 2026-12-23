// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {PqzRegFixture} from "./PqzRegFixture.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {WrappedPqzToken} from "../../../src/pqz/WrappedPqzToken.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {IGovernance} from "../../../src/governance/IGovernance.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../../src/ua/UAKinds.sol";
import {Holder} from "../helpers/RegFixture.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {regArgs} from "../../helpers/Catalogue.sol";
import {IKindMasks, kindMasks} from "../../helpers/KindMasks.sol";
import {nid} from "../../helpers/Ids.sol";

/// The configuration of the taxed confidential payment (spec 2026-12-22-pqz-taxed-payment.md §3.3, PTX-0005 to PTX-0008,
/// PTX-0014; CTR-GOV-0035, CTR-GOV-0036) on kinds 12 and 13: one token with features 23 `TAX`, 33 `RELAY_FEE_MIN` and 34
/// `TAX_ACCOUNT`, admin `ownerA` with no grant delay, bit 23 with the issuer seat. The PQZ precompile is mocked. UNAUDITED.
abstract contract PqzTaxConfigBase is PqzRegFixture {
    uint8 internal constant TAX = 23;
    uint8 internal constant FEE_MIN = 33;
    uint8 internal constant ACCOUNT = 34;
    bytes32 internal constant TAX_TO = bytes32(uint256(0x7A0));

    function setUp() public virtual override {
        super.setUp();
        tok = _taxToken(_taxCfg(), "conf-tax");
        w = WrappedPqzToken(payable(address(tok)));
    }

    function _taxCfg() internal view returns (IFactoryToken.TokenConfig memory c) {
        c = _regCfg();
        c.grantDelay = 0;
        c.features |= (uint256(1) << TAX) | (uint256(1) << FEE_MIN) | (uint256(1) << ACCOUNT);
        c.reg.taxRecipient = TAX_TO;
    }

    function _taxToken(IFactoryToken.TokenConfig memory c, bytes32 salt) internal returns (NormalPqzToken) {
        return NormalPqzToken(factory.createToken(_kind(), 1, abi.encode(c), salt));
    }

    function _gov() internal view returns (IGovernance) {
        return IGovernance(address(tok));
    }

    function _word() internal view returns (bytes32) {
        return EnvKit.codeUidOf(address(tok));
    }

    function _grantTo(uint8 bit, bytes32 a) internal {
        bytes32 c = _word();
        vm.prank(ownerA);
        _gov().grantRole(bit, a, c);
    }

    /// An `msig` UA: its kind and its authorization answered by the registry (mocked).
    function _msig(bytes32 seed) internal returns (bytes32 ms) {
        ms = keccak256(abi.encode("msig", seed));
        vm.mockCall(address(reg), abi.encodeCall(IUARegistry.kindOf, (ms)), abi.encode(UAKinds.MSIG));
        vm.mockCall(address(reg), abi.encodeWithSelector(IUARegistry.requireAuthorized.selector, ms), "");
    }

    /// A limited grant's words with nothing bound.
    function _terms() internal pure returns (IGovernance.GrantTerms memory t) {
        t.max = type(uint128).max;
    }

    function _setGrant(uint8 bit, bytes32 a, IGovernance.GrantTerms memory t) internal {
        bytes32 c = _word();
        vm.prank(ownerA);
        _gov().setGrant(bit, a, t, c);
    }

    // ------------------------------------------------------------------ the bits (PTX-0008, CTR-GOV-0035, CTR-GOV-0036)

    /// Bit 34 is contract-only and an `msig` UA counts; a single-key UA and an EOA do not. Bit 33 takes any holder.
    function test_bit34_msigGrant() public {
        bytes32 ms = _msig("34");
        _grantTo(ACCOUNT, ms);
        assertTrue(_gov().hasRole(ACCOUNT, ms), "an msig UA holds bit 34");
        bytes32 h = nid(address(new Holder()));
        _grantTo(ACCOUNT, h);
        assertTrue(_gov().hasRole(ACCOUNT, h), "a contract holds bit 34");
        bytes32[2] memory no = [alice, nid(address(0xE0A))];
        bytes32 c = _word();
        for (uint256 i; i < 2; ++i) {
            vm.prank(ownerA);
            vm.expectRevert(abi.encodeWithSelector(IGovernance.RoleNotContract.selector, ACCOUNT, no[i]));
            _gov().grantRole(ACCOUNT, no[i], c);
            _grantTo(FEE_MIN, no[i]);
            assertTrue(_gov().hasRole(FEE_MIN, no[i]), "bit 33: any holder");
        }
        assertFalse(_gov().hasRole(FEE_MIN, nid(issuer)), "bit 33 is not in the issuer seat");
        assertFalse(_gov().hasRole(ACCOUNT, nid(issuer)), "nor bit 34");
    }

    /// Bits 33 and 34 are features of this kind and of no kind outside 10 to 13.
    function test_bit34_kinds() public {
        uint256 both = (uint256(1) << FEE_MIN) | (uint256(1) << ACCOUNT);
        assertEq(_gov().features() & both, both, "set at creation");
        for (uint8 b = FEE_MIN; b <= ACCOUNT; ++b) {
            IFactoryToken.TokenConfig memory c = _cfg(uint256(1) << 40);
            factory.createToken(IOpenFactory.TokenKind.NORMAL_PQZ, 1, abi.encode(c), bytes32(uint256(b)));
            c.features |= uint256(1) << b;
            vm.expectRevert(abi.encodeWithSelector(IGovernance.FeatureInvalidForKind.selector, b));
            factory.createToken(IOpenFactory.TokenKind.NORMAL_PQZ, 1, abi.encode(c), bytes32(uint256(b) + 100));
        }
    }

    /// A limited grant of bit 34 takes `validUntil`, `maxUses` and `delegable`; each other word is refused by its index.
    function test_taxAccount_grantWords_refused() public {
        bytes32 h = nid(address(new Holder()));
        bytes32 c = _word();
        for (uint256 i; i < 6; ++i) {
            IGovernance.GrantTerms memory t = _terms();
            (t.validUntil, t.maxUses) = (uint64(block.timestamp + 1 days), 2);
            uint8 word;
            if (i == 0) (t.min, word) = (1, 0);
            else if (i == 1) (t.max, word) = (9, 1);
            else if (i == 2) (t.total, word) = (9, 2);
            else if (i == 3) (t.perWindow, t.window, word) = (9, 1 hours, 3);
            else if (i == 4) (t.window, word) = (1 hours, 8);
            else (t.scope, word) = (alice, 7);
            vm.prank(ownerA);
            vm.expectRevert(abi.encodeWithSelector(IGovernance.GrantWordRefused.selector, ACCOUNT, word));
            _gov().setGrant(ACCOUNT, h, t, c);
        }
        IGovernance.GrantTerms memory ok = _terms();
        (ok.validUntil, ok.maxUses) = (uint64(block.timestamp + 1 days), 2);
        _setGrant(ACCOUNT, h, ok);
        assertTrue(_gov().hasRole(ACCOUNT, h), "validUntil and maxUses alone");
        ok.delegable = true;
        _setGrant(ACCOUNT, h, ok);
    }

    /// 23, 33 and 34 are chosen at creation: `enableFeature` refuses each, set or not.
    function test_features_notEnableable() public {
        bytes32 c = _word();
        for (uint256 s; s < 2; ++s) {
            uint8[3] memory bits = [TAX, FEE_MIN, ACCOUNT];
            for (uint256 i; i < 3; ++i) {
                if (s == 1) {
                    vm.prank(ownerA);
                    _gov().disableFeature(bits[i], c); // at once: none is delay-relaxed
                    assertEq(_gov().features() & (uint256(1) << bits[i]), 0);
                }
                vm.prank(ownerA);
                vm.expectRevert(abi.encodeWithSelector(IGovernance.FeatureNotEnableable.selector, bits[i]));
                _r().enableFeature(bits[i], c);
            }
        }
    }
}

contract PqzTaxConfig12Test is PqzTaxConfigBase {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }
}

contract PqzTaxConfig13Test is PqzTaxConfigBase {
    function _isWrapped() internal pure override returns (bool) {
        return true;
    }
}

/// The governance masks of every token kind, one row each, written as literal bits (one byte per bit): what bits 33 and 34
/// add to kinds 12 and 13 and to no other kind. The Zether round moves the rows of kinds 10 and 11.
contract ConfTaxMasksTest is Test {
    bytes internal constant NORMAL = hex"000102111e";
    bytes internal constant NORMAL_R = hex"011e";
    bytes internal constant WRAPPED = hex"0001030411191a1b1f";
    bytes internal constant WRAPPED_R = hex"0103041a1b";
    bytes internal constant REG_C = hex"050607090a1516171c"; // 5-7, 9, 10, 21, 22, 23, 28: a confidential kind's; + 8 on 8, 9
    bytes internal constant REG_CR = hex"050607090a151617";
    bytes internal constant CONTRACT_ONLY = hex"0506070a15";
    address internal constant REGISTRY = address(0x4E6);

    function _b(bytes memory list) internal pure returns (uint256 m) {
        for (uint256 i; i < list.length; ++i) {
            m |= uint256(1) << uint8(list[i]);
        }
    }

    /// `[valid, role, contract-only]` of kind `k` as pinned.
    function _row(uint8 k) internal pure returns (uint256 v, uint256 r, uint256 c) {
        bool wrapped = k % 2 == 1;
        (v, r) = wrapped ? (_b(WRAPPED), _b(WRAPPED_R)) : (_b(NORMAL), _b(NORMAL_R));
        if (wrapped) c = _b(hex"03");
        if (k >= 8) (v, r, c) = (v | _b(REG_C), r | _b(REG_CR), c | _b(CONTRACT_ONLY));
        if (k == 8 || k == 9) (v, r) = (v | 1 << 8, r | 1 << 8);
        if (k == 4 || k == 5 || k == 12 || k == 13) (v, r) = (v | _b(hex"18"), r | _b(hex"18"));
        if ((k >= 2 && k <= 5) || k >= 10) (v, r) = (v | _b(hex"20"), r | _b(hex"20"));
        if (k >= 12) (v, r, c) = (v | _b(hex"2122"), r | _b(hex"2122"), c | _b(hex"22"));
    }

    function _kind(uint8 k) internal {
        IKindMasks t = kindMasks(k, address(this), regArgs());
        (uint256 v, uint256 r, uint256 c) = _row(k);
        uint256[6] memory m = t.masks();
        string memory n = vm.toString(k);
        assertEq(m[0], v, string.concat("valid ", n));
        assertEq(m[1], r, string.concat("roles ", n));
        assertEq(m[2], c, string.concat("contract-only ", n));
        uint256 both = _b(hex"2122");
        assertEq((m[3] | m[4] | m[5] | GovernanceBits.ISSUER_BITS) & both, 0, "33, 34: no scalar, scope, delay, seat");
        // the grant check, with the kind's own masks: bits 33 and 34 are roles of kinds 12 and 13 alone; an `msig` UA holds
        // each contract-only regulated bit of kinds 8 to 13 as built
        bytes32 ms = keccak256("ms");
        vm.mockCall(REGISTRY, abi.encodeCall(IUARegistry.kindOf, (ms)), abi.encode(UAKinds.MSIG));
        for (uint8 b = 33; b <= 34; ++b) {
            if (k < 12) vm.expectRevert(abi.encodeWithSelector(IGovernance.NoSuchRole.selector, b));
            t.grant(b, ms, REGISTRY);
        }
        if (k < 8) return;
        uint8[5] memory five = [5, 6, 7, 10, 21];
        for (uint256 i; i < 5; ++i) {
            t.grant(five[i], keccak256(abi.encode("ms", five[i])), _msigAt(keccak256(abi.encode("ms", five[i]))));
        }
        if (k % 2 == 0) return;
        vm.expectRevert(abi.encodeWithSelector(IGovernance.RoleNotContract.selector, uint8(3), ms));
        t.grant(3, ms, REGISTRY); // bit 3 stays a native contract's
    }

    function _msigAt(bytes32 ms) internal returns (address) {
        vm.mockCall(REGISTRY, abi.encodeCall(IUARegistry.kindOf, (ms)), abi.encode(UAKinds.MSIG));
        return REGISTRY;
    }

    function test_masks_unchanged_otherKinds() public {
        for (uint8 k; k < 12; ++k) {
            if (k != 6 && k != 7) _kind(k);
        }
    }

    function test_masks_kinds12_13() public {
        _kind(12);
        _kind(13);
    }

    /// Bit 21 `MODERATE` is what it was: valid, a role, contract-only and scalar on kinds 8 to 13, no scope, not delay-relaxed.
    function test_bit21_unchanged() public {
        uint256 b = 1 << 21;
        for (uint8 k = 8; k < 14; ++k) {
            uint256[6] memory m = kindMasks(k, address(this), regArgs()).masks();
            assertEq(m[0] & m[1] & m[2] & m[3] & b, b, vm.toString(k));
            assertEq((m[4] | m[5]) & b, 0, vm.toString(k));
        }
        assertEq(GovernanceBits.REGULATED_ROLES, _b(CONTRACT_ONLY), "the shared constant");
    }
}
