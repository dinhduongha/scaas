// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {IGovernance} from "../../../src/governance/IGovernance.sol";
import {IAdmin} from "../../../src/governance/IAdmin.sol";
import {IRegulatedToken, IConfidentialTax} from "../../../src/regulated/IRegulatedToken.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../../src/ua/UAKinds.sol";
import {Holder} from "../helpers/RegFixture.sol";
import {TaxVersions} from "../helpers/TaxVersions.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {nid} from "../../helpers/Ids.sol";

/// The configuration of the taxed confidential payment (spec 2026-12-22-pqz-taxed-payment.md §3.3, PTX-0005 to PTX-0008,
/// PTX-0014; CTR-GOV-0035, CTR-GOV-0036), one library behind kinds 10 to 13: the setters' and views' tests over one token
/// with features 23 `TAX`, 33 `RELAY_FEE_MIN` and 34 `TAX_ACCOUNT`, its admin without a grant delay, bit 23 with the issuer
/// seat. A kind's suite fills `_s` and the hooks. UNAUDITED.
abstract contract ConfTaxSuite is Test, TaxVersions {
    uint8 internal constant TAX = 23;
    uint8 internal constant FEE_MIN = 33;
    uint8 internal constant ACCOUNT = 34;
    bytes32 internal constant TAX_TO = bytes32(uint256(0x7A0));
    /// `scaas.regulated` (RegulatedLib._STORAGE)
    bytes32 internal constant REGULATED_SLOT = 0xb2c09f76d73c73fd19cb676c5bc2ea2b05d0674d12ed1b6dc6508457a3913d00;

    struct Subject {
        address token;
        IOpenFactory factory;
        IOpenFactory.TokenKind kind;
        /// The unregulated kind of the same family.
        IOpenFactory.TokenKind baseKind;
        address registry;
        address admin;
        address issuer;
        uint64 maxShielded;
        /// Six UAs with a current key of the token's kind.
        bytes32[6] p;
    }

    Subject internal _s;

    /// The regulated config without, then with the taxed payment; the base kind's.
    function _plainCfg() internal view virtual returns (IFactoryToken.TokenConfig memory);
    function _baseCfg() internal view virtual returns (IFactoryToken.TokenConfig memory);
    /// A token of `c` becomes the subject.
    function _use(IFactoryToken.TokenConfig memory c, bytes32 salt) internal virtual;
    function _doFreeze(bytes32 a) internal virtual;
    /// `a` gets the flag that `_denyList()`'s registry denies.
    function _doDeny(bytes32 a) internal virtual;
    function _denyList() internal view virtual returns (address registry, uint64 flags);
    /// Accounts that are no tax account of a token with an auditor.
    function _badAccounts() internal virtual returns (bytes32[] memory);

    function _taxCfg() internal view returns (IFactoryToken.TokenConfig memory c) {
        c = _plainCfg();
        c.grantDelay = 0;
        c.features |= (uint256(1) << TAX) | (uint256(1) << FEE_MIN) | (uint256(1) << ACCOUNT);
        c.reg.taxRecipient = TAX_TO;
    }

    function _gov() internal view returns (IGovernance) {
        return IGovernance(_s.token);
    }

    function _word() internal view returns (bytes32) {
        return EnvKit.codeUidOf(_s.token);
    }

    function _grantTo(uint8 bit, bytes32 a) internal {
        bytes32 c = _word();
        vm.prank(_s.admin);
        _gov().grantRole(bit, a, c);
    }

    /// An `msig` UA: its kind and its authorization answered by the registry (mocked).
    function _msig(bytes32 seed) internal returns (bytes32 ms) {
        ms = keccak256(abi.encode("msig", seed));
        vm.mockCall(_s.registry, abi.encodeCall(IUARegistry.kindOf, (ms)), abi.encode(UAKinds.MSIG));
        vm.mockCall(_s.registry, abi.encodeWithSelector(IUARegistry.requireAuthorized.selector, ms), "");
    }

    /// A limited grant's words with nothing bound.
    function _terms() internal pure returns (IGovernance.GrantTerms memory t) {
        t.max = type(uint128).max;
    }

    function _setGrant(uint8 bit, bytes32 a, IGovernance.GrantTerms memory t) internal {
        bytes32 c = _word();
        vm.prank(_s.admin);
        _gov().setGrant(bit, a, t, c);
    }

    // ------------------------------------------------------------------ the bits (PTX-0008, CTR-GOV-0035, CTR-GOV-0036)

    function _level(uint8 l) internal {
        bytes32 c = _word();
        vm.prank(_s.admin);
        _gov().setRoleHolderLevel(l, c);
    }

    /// Bit 34 follows the role-holder level (CTR-GOV-0038) as bit 33 does: at 0 an EOA, a single-key UA, an `msig` UA and a
    /// contract hold it, at 1 the last two, at 2 the contract. None of the two is in the issuer seat.
    function test_bit34_msigGrant() public {
        bytes32[4] memory ids = [nid(address(0xE0A)), _s.p[0], _msig("34"), nid(address(new Holder()))];
        assertFalse(_gov().hasRole(FEE_MIN, nid(_s.issuer)), "bit 33 is not in the issuer seat");
        assertFalse(_gov().hasRole(ACCOUNT, nid(_s.issuer)), "nor bit 34");
        for (uint8 l; l < 3; ++l) {
            if (l != 0) _level(l);
            for (uint8 b = FEE_MIN; b <= ACCOUNT; ++b) {
                for (uint256 i; i < 4; ++i) {
                    if (l != 0 && i <= l) {
                        bytes32 c = _word();
                        vm.prank(_s.admin);
                        vm.expectRevert(abi.encodeWithSelector(IGovernance.RoleNotContract.selector, b, ids[i]));
                        _gov().grantRole(b, ids[i], c);
                    } else {
                        _grantTo(b, ids[i]);
                    }
                    assertTrue(_gov().hasRole(b, ids[i]), "a holder of level 0 keeps the bit");
                }
            }
        }
    }

    /// Bits 33 and 34 are features of this kind and of no kind outside 10 to 13.
    function test_bit34_kinds() public {
        uint256 both = (uint256(1) << FEE_MIN) | (uint256(1) << ACCOUNT);
        assertEq(_gov().features() & both, both, "set at creation");
        for (uint8 b = FEE_MIN; b <= ACCOUNT; ++b) {
            IFactoryToken.TokenConfig memory c = _baseCfg();
            _s.factory.createToken(_s.baseKind, 1, abi.encode(c), bytes32(uint256(b)));
            c.features |= uint256(1) << b;
            vm.expectRevert(abi.encodeWithSelector(IGovernance.FeatureInvalidForKind.selector, b));
            _s.factory.createToken(_s.baseKind, 1, abi.encode(c), bytes32(uint256(b) + 100));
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
            else (t.scope, word) = (_s.p[0], 7);
            vm.prank(_s.admin);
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
                    vm.prank(_s.admin);
                    _gov().disableFeature(bits[i], c); // at once: none is delay-relaxed
                    assertEq(_gov().features() & (uint256(1) << bits[i]), 0);
                }
                vm.prank(_s.admin);
                vm.expectRevert(abi.encodeWithSelector(IGovernance.FeatureNotEnableable.selector, bits[i]));
                IRegulatedToken(_s.token).enableFeature(bits[i], c);
            }
        }
    }

    // ------------------------------------------------------------------ the tax classes (PTX-0006, PTX-0003)

    uint64 internal constant NOTICE = 3 days;
    uint32 internal constant PPM = 1_000_000;
    uint64 internal constant ALL = type(uint64).max;

    function _t() internal view returns (IConfidentialTax) {
        return IConfidentialTax(_s.token);
    }

    function _notice(uint64 n) internal {
        vm.mockCall(address(_s.factory), abi.encodeCall(IOpenFactory.noticePeriod, ()), abi.encode(n));
    }

    /// `setConfTaxClass` by the holder of bit 23, the _s.issuer.
    function _class(uint8 id, uint8 mode, uint32 lo, uint32 hi, bool capped, uint64 floor) internal {
        bytes32 c = _word();
        vm.prank(_s.issuer);
        _t().setConfTaxClass(id, mode, lo, hi, capped, floor, c);
    }

    function _classRefused(bytes memory err, uint8 id, uint8 mode, uint32 lo, uint32 hi, bool capped, uint64 floor)
        internal
    {
        bytes32 c = _word();
        vm.prank(_s.issuer);
        vm.expectRevert(err);
        _t().setConfTaxClass(id, mode, lo, hi, capped, floor, c);
    }

    function _t1(uint8 id, uint32 rate) internal {
        _class(id, 1, rate, 0, false, 0);
    }

    function _retire(uint8 id) internal {
        bytes32 c = _word();
        vm.prank(_s.issuer);
        _t().retireConfTaxClass(id, c);
    }

    function _terms(uint8 mode, uint32 lo, uint64 floor, uint32 hi, uint64 cap)
        internal
        pure
        returns (IConfidentialTax.TaxTerms memory)
    {
        return IConfidentialTax.TaxTerms(mode, lo, floor, hi, cap);
    }

    function _is(IConfidentialTax.TaxTerms memory a, IConfidentialTax.TaxTerms memory b, string memory what)
        internal
        pure
    {
        assertEq(abi.encode(a), abi.encode(b), what);
    }

    /// Class `id` is `t` in force, `p` pending until `eta` (0: nothing pending), retiring at `at`; the list says the same.
    function _shows(
        uint8 id,
        IConfidentialTax.TaxTerms memory t,
        IConfidentialTax.TaxTerms memory p,
        uint64 eta,
        uint64 at
    ) internal view {
        IConfidentialTax.ConfTaxClass memory c = _t().confTaxClass(id);
        assertEq(c.taxClass, id);
        _is(c.terms, t, "in force");
        _is(c.pending, p, "pending");
        assertEq(c.eta, eta, "eta");
        assertEq(c.retiresAt, at, "retirement");
        IConfidentialTax.ConfTaxClass[] memory l = _t().confTaxClasses();
        for (uint256 i; i < l.length; ++i) {
            if (l[i].taxClass == id) {
                assertEq(abi.encode(l[i]), abi.encode(c), "the list");
                return;
            }
        }
        revert("not listed");
    }

    /// A default tax account of the token (no class without one).
    function _default() internal {
        bytes32 c = _word();
        vm.prank(_s.issuer);
        _t().setConfTaxAccount(_s.p[2], c);
    }

    /// The default account, the notice period and class 1, T1 10 %.
    function _one() internal {
        _default();
        _notice(NOTICE);
        _t1(1, 100_000);
    }

    IConfidentialTax.TaxTerms internal none;

    function test_class_modeTable() public {
        _default();
        assertEq(_t().confTaxClasses().length, 0, "no class at creation");
        assertEq(_t().liveTaxClassCount(), 0);
        _class(1, 1, 80_000, 0, false, 0);
        _class(2, 2, 50_000, 100_000, true, 0);
        _class(3, 2, 50_000, 0, false, 0);
        _class(4, 3, 0, 0, false, 5);
        _class(16, 2, 0, PPM, true, 0);
        _shows(1, _terms(1, 80_000, 0, 80_000, 0), none, 0, 0);
        _shows(2, _terms(2, 50_000, 0, 100_000, 0), none, 0, 0);
        _shows(3, _terms(2, 50_000, 0, PPM, ALL), none, 0, 0);
        _shows(4, _terms(3, 0, 5, PPM, ALL), none, 0, 0);
        _shows(16, _terms(2, 0, 0, PPM, 0), none, 0, 0);
        assertEq(_t().liveTaxClassCount(), 5);
        vm.expectRevert(abi.encodeWithSelector(IConfidentialTax.ConfTaxClassUnknown.selector, uint8(5)));
        _t().confTaxClass(5);
    }

    function test_class_unusedParam_refused() public {
        _default();
        bytes memory e = abi.encodeWithSelector(IConfidentialTax.ConfTaxTermsInvalid.selector);
        // T1: a second rate, `capped`, a floor; a rate above 100 %
        _classRefused(e, 1, 1, 80_000, 80_000, false, 0);
        _classRefused(e, 1, 1, 80_000, 0, true, 0);
        _classRefused(e, 1, 1, 80_000, 0, false, 1);
        _classRefused(e, 1, 1, PPM + 1, 0, false, 0);
        // T2: a maximum without `capped`, a floor, a minimum above the maximum, each rate above 100 %
        _classRefused(e, 1, 2, 80_000, 90_000, false, 0);
        _classRefused(e, 1, 2, 80_000, 90_000, true, 1);
        _classRefused(e, 1, 2, 80_000, 79_999, true, 0);
        _classRefused(e, 1, 2, 80_000, PPM + 1, true, 0);
        _classRefused(e, 1, 2, PPM + 1, 0, false, 0);
        // T3: each rate, `capped`, a floor above `maxShielded`
        _classRefused(e, 1, 3, 1, 0, false, 5);
        _classRefused(e, 1, 3, 0, 1, false, 5);
        _classRefused(e, 1, 3, 0, 0, true, 5);
        _classRefused(e, 1, 3, 0, 0, false, uint64(1 << 40) + 1);
        // no other mode
        _classRefused(e, 1, 0, 0, 0, false, 0);
        _classRefused(e, 1, 4, 0, 0, false, 0);
        assertEq(_t().confTaxClasses().length, 0, "nothing was added");
        _class(1, 1, PPM, 0, false, 0); // controls: each bound itself
        _class(2, 2, 80_000, 80_000, true, 0);
        _class(3, 3, 0, 0, false, uint64(1 << 40));
    }

    function test_class_add_atOnce() public {
        _default();
        _notice(NOTICE);
        vm.expectEmit(_s.token);
        emit IConfidentialTax.ConfTaxClassSet(7, none, _terms(1, 80_000, 0, 80_000, 0), 0);
        _t1(7, 80_000);
        _shows(7, _terms(1, 80_000, 0, 80_000, 0), none, 0, 0);
        assertEq(_t().liveTaxClassCount(), 1);
    }

    function test_class_seventeenth_refused() public {
        _default();
        for (uint8 id = 1; id <= 16; ++id) {
            _t1(id, id);
        }
        assertEq(_t().liveTaxClassCount(), 16);
        assertEq(_t().confTaxClasses().length, 16);
        _classRefused(abi.encodeWithSelector(IConfidentialTax.ConfTaxClassUnknown.selector, 17), 17, 1, 1, 0, false, 0);
        _classRefused(abi.encodeWithSelector(IConfidentialTax.ConfTaxClassUnknown.selector, 0), 0, 1, 1, 0, false, 0);
    }

    /// Each word that moves against the payer waits: the old terms until `eta`, the new ones from it on.
    function test_class_tighten_waits() public {
        _one();
        uint64 eta = uint64(block.timestamp) + NOTICE;
        vm.expectEmit(_s.token);
        emit IConfidentialTax.ConfTaxClassSet(
            1, _terms(1, 100_000, 0, 100_000, 0), _terms(1, 120_000, 0, 120_000, 0), eta
        );
        _t1(1, 120_000);
        _shows(1, _terms(1, 100_000, 0, 100_000, 0), _terms(1, 120_000, 0, 120_000, 0), eta, 0);
        vm.warp(eta - 1);
        _is(_t().confTaxClass(1).terms, _terms(1, 100_000, 0, 100_000, 0), "a second before");
        vm.warp(eta);
        _shows(1, _terms(1, 120_000, 0, 120_000, 0), none, 0, 0);
        // a lower T1 rate lowers the upper bound too: it is no relaxation either
        _t1(1, 80_000);
        assertEq(_t().confTaxClass(1).eta, eta + NOTICE, "a lower exact rate waits");
        // T3: a raised floor waits; T2: a lowered maximum waits
        _class(2, 3, 0, 0, false, 5);
        _class(2, 3, 0, 0, false, 6);
        assertEq(_t().confTaxClass(2).eta, eta + NOTICE, "taxFloor");
        _class(3, 2, 10, 90, true, 0);
        _class(3, 2, 10, 89, true, 0);
        assertEq(_t().confTaxClass(3).eta, eta + NOTICE, "taxRateHi");
        _class(4, 2, 10, 0, false, 0);
        _class(4, 2, 10, PPM, true, 0);
        assertEq(_t().confTaxClass(4).eta, eta + NOTICE, "taxCap");
    }

    function test_class_relax_atOnce_clearsPending() public {
        _one();
        _t1(1, 120_000); // pending
        vm.expectEmit(_s.token);
        emit IConfidentialTax.ConfTaxClassSet(1, _terms(1, 100_000, 0, 100_000, 0), _terms(2, 90_000, 0, 110_000, 0), 0);
        _class(1, 2, 90_000, 110_000, true, 0); // wider on both sides, another mode
        _shows(1, _terms(2, 90_000, 0, 110_000, 0), none, 0, 0);
        vm.warp(block.timestamp + NOTICE);
        _shows(1, _terms(2, 90_000, 0, 110_000, 0), none, 0, 0); // the cancelled change never matures
    }

    /// A later change is judged against the matured terms, not against the ones they replaced.
    function test_class_maturedPendingFolds() public {
        _one();
        _class(1, 2, 150_000, 200_000, true, 0);
        vm.warp(block.timestamp + NOTICE);
        _class(1, 2, 140_000, 200_000, true, 0); // a relaxation of 15 %, a tightening of the 10 % before it
        _shows(1, _terms(2, 140_000, 0, 200_000, 0), none, 0, 0);
        _class(1, 2, 160_000, 200_000, true, 0);
        vm.warp(block.timestamp + NOTICE);
        _class(1, 2, 170_000, 200_000, true, 0); // the matured 16 % stays in force while 17 % waits
        _shows(
            1, _terms(2, 160_000, 0, 200_000, 0), _terms(2, 170_000, 0, 200_000, 0), uint64(block.timestamp) + NOTICE, 0
        );
    }

    function test_class_retire_waitsNotice() public {
        _one();
        uint64 at = uint64(block.timestamp) + NOTICE;
        vm.expectEmit(_s.token);
        emit IConfidentialTax.ConfTaxClassRetirementSet(1, 0, at);
        _retire(1);
        _shows(1, _terms(1, 100_000, 0, 100_000, 0), none, 0, at);
        vm.warp(at - 1);
        assertEq(_t().liveTaxClassCount(), 1, "live until then");
        vm.warp(at);
        assertEq(_t().liveTaxClassCount(), 0, "retired");
        assertEq(_t().confTaxClass(1).retiresAt, at, "still listed");
        bytes32 c = _word();
        vm.prank(_s.issuer);
        vm.expectRevert(abi.encodeWithSelector(IConfidentialTax.ConfTaxClassUnknown.selector, uint8(2)));
        _t().retireConfTaxClass(2, c);
    }

    /// A pending change of the mode: each set of words is shown with its own mode, before and after its `eta`.
    function test_class_modeChange_showsEachMode() public {
        _one();
        uint64 eta = uint64(block.timestamp) + NOTICE;
        _class(1, 3, 0, 0, false, 5); // T1 10 % -> T3: `taxFloor` rises
        _shows(1, _terms(1, 100_000, 0, 100_000, 0), _terms(3, 0, 5, PPM, ALL), eta, 0);
        vm.warp(eta - 1);
        _shows(1, _terms(1, 100_000, 0, 100_000, 0), _terms(3, 0, 5, PPM, ALL), eta, 0);
        vm.warp(eta);
        _shows(1, _terms(3, 0, 5, PPM, ALL), none, 0, 0);
        _class(1, 2, 0, 0, false, 0); // T3 -> T2 without a maximum: no word tightens, so the new mode is in force at once
        _shows(1, _terms(2, 0, 0, PPM, ALL), none, 0, 0);
    }

    /// A second retirement call just before the first matures restarts the time: the class stays live until the new one.
    function test_class_retire_again_restarts() public {
        _one();
        uint64 first = uint64(block.timestamp) + NOTICE;
        _retire(1);
        vm.warp(first - 1);
        vm.expectEmit(_s.token);
        emit IConfidentialTax.ConfTaxClassRetirementSet(1, first, first - 1 + NOTICE);
        _retire(1);
        vm.warp(first);
        assertEq(_t().liveTaxClassCount(), 1, "live past the first time");
        vm.warp(first - 1 + NOTICE);
        assertEq(_t().liveTaxClassCount(), 0, "retired at the second");
    }

    function test_class_retire_cancelledBySet() public {
        _one();
        _retire(1);
        _t1(1, 100_000);
        vm.warp(block.timestamp + NOTICE);
        _shows(1, _terms(1, 100_000, 0, 100_000, 0), none, 0, 0);
        _retire(1);
        _t1(1, 120_000); // a tightening cancels it too, and waits itself
        vm.warp(block.timestamp + NOTICE);
        _shows(1, _terms(1, 120_000, 0, 120_000, 0), none, 0, 0);
        assertEq(_t().liveTaxClassCount(), 1);
    }

    function test_class_retiredIdNeverReused() public {
        _one();
        _t1(2, 80_000);
        _retire(1);
        vm.warp(block.timestamp + NOTICE);
        bytes memory e = abi.encodeWithSelector(IConfidentialTax.ConfTaxClassRetired.selector, 1);
        _classRefused(e, 1, 1, 100_000, 0, false, 0);
        _classRefused(e, 1, 2, 0, 0, false, 0);
        bytes32 c = _word();
        vm.prank(_s.issuer);
        vm.expectRevert(e);
        _t().retireConfTaxClass(1, c);
        _t1(2, 80_000); // control: the live one
    }

    function test_class_changeOneLeavesOthers() public {
        _one();
        _t1(2, 80_000);
        bytes memory two = abi.encode(_t().confTaxClass(2));
        _t1(1, 120_000);
        _retire(1);
        assertEq(abi.encode(_t().confTaxClass(2)), two);
        vm.warp(block.timestamp + NOTICE);
        assertEq(abi.encode(_t().confTaxClass(2)), two);
    }

    function test_class_missingRole() public {
        _one();
        address h = address(new Holder());
        bytes32 c = _word();
        for (uint8 b = FEE_MIN; b <= ACCOUNT; ++b) {
            _grantTo(b, nid(h));
        }
        bytes memory e = abi.encodeWithSelector(IGovernance.MissingRole.selector, TAX, nid(h));
        vm.prank(h);
        vm.expectRevert(e);
        _t().setConfTaxClass(1, 1, 1, 0, false, 0, c);
        vm.prank(h);
        vm.expectRevert(e);
        _t().retireConfTaxClass(1, c);
        _grantTo(TAX, nid(h)); // control
        vm.prank(h);
        _t().retireConfTaxClass(1, c);
    }

    function test_class_wrongChainWord() public {
        _one();
        bytes32 c = _word();
        bytes memory e = abi.encodeWithSelector(IAdmin.ChainUidMismatch.selector, c, bytes32(uint256(1)));
        vm.startPrank(_s.issuer);
        vm.expectRevert(e);
        _t().setConfTaxClass(1, 1, 1, 0, false, 0, bytes32(uint256(1)));
        vm.expectRevert(e);
        _t().retireConfTaxClass(1, bytes32(uint256(1)));
        _t().retireConfTaxClass(1, c);
        vm.stopPrank();
    }

    /// Feature 23 without a public `taxRecipient`, and the reverse, are refused at creation as before (R15).
    function test_init_taxRecipientRuleUnchanged() public {
        IFactoryToken.TokenConfig memory c = _taxCfg();
        c.reg.taxRecipient = 0;
        vm.expectRevert(IRegulatedToken.RegulatedConfigInvalid.selector);
        _s.factory.createToken(_s.kind, 1, abi.encode(c), "r");
        c = _taxCfg();
        c.features &= ~(uint256(1) << TAX);
        vm.expectRevert(IRegulatedToken.RegulatedConfigInvalid.selector);
        _s.factory.createToken(_s.kind, 1, abi.encode(c), "r");
        _s.factory.createToken(_s.kind, 1, abi.encode(_taxCfg()), "r");
    }

    /// Review Focus 5: with a notice period of 0 every change is in force for the next call and nothing stays pending.
    function test_noticeZero_inForceAtOnce() public {
        _default();
        _notice(0);
        _t1(1, 100_000);
        _t1(1, 120_000);
        _shows(1, _terms(1, 120_000, 0, 120_000, 0), none, 0, 0);
        _retire(1);
        assertEq(_t().liveTaxClassCount(), 0);
        _min(100);
        _minIs(100, 0, 0);
        _floors(7, 0);
        _floorsAre(7, 0, 0, 0, 0);
        _floors(0, 9);
        _floorsAre(0, 9, 0, 0, 0);
    }

    // ------------------------------------------------------------------ the versions (PFS-0010, PFS-0014)

    /// The holder of `s`'s bit, with what a first class needs.
    function _versionSetter(What s) private returns (address h) {
        h = s == What.FEE_FLOORS ? address(0xFEE2) : _s.issuer;
        if (s == What.FEE_FLOORS) _grantTo(FEE_MIN, nid(h));
        else if (s == What.CLASS) _default();
    }

    function test_versions_class() public {
        _versionsOf(_s.token, address(_s.factory), _versionSetter(What.CLASS), What.CLASS);
    }

    function test_versions_minAmt() public {
        _versionsOf(_s.token, address(_s.factory), _versionSetter(What.MIN_AMT), What.MIN_AMT);
    }

    function test_versions_feeFloors() public {
        _versionsOf(_s.token, address(_s.factory), _versionSetter(What.FEE_FLOORS), What.FEE_FLOORS);
    }

    function test_versions_rate() public {
        _versionsOf(_s.token, address(_s.factory), _versionSetter(What.RATE), What.RATE);
    }

    function test_versionsEnd() public {
        for (uint8 i; i < 4; ++i) {
            _versionsEnd(_s.token, address(_s.factory), _versionSetter(What(i)), What(i));
        }
    }

    function _classRowIs(uint8 id, uint16 version, IConfidentialTax.TaxTerms memory t, uint64 from) private view {
        (IConfidentialTax.TaxTerms memory got, uint64 at) = _t().confTaxClassAt(id, version);
        _is(got, t, "the row");
        assertEq(at, from, "its time");
    }

    /// Every word of each mode is in the row; each class has its own numbers; a retired class keeps its rows and gets no version
    /// for the retirement; an id that was never added has none.
    function test_versions_eachClassItsOwn() public {
        _one();
        uint64 at = uint64(block.timestamp);
        vm.warp(at + 1);
        _class(2, 2, 50_000, 100_000, true, 0);
        _class(3, 2, 50_000, 0, false, 0);
        _t1(1, 120_000); // waits
        uint64 eta = at + 1 + NOTICE;
        for (uint256 i; i < 2; ++i) {
            _classRowIs(1, 1, _terms(1, 100_000, 0, 100_000, 0), at);
            _classRowIs(2, 1, _terms(2, 50_000, 0, 100_000, 0), at + 1);
            _classRowIs(3, 1, _terms(2, 50_000, 0, PPM, ALL), at + 1);
            _classRowIs(1, 2, i == 0 ? _terms(0, 0, 0, 0, 0) : _terms(1, 120_000, 0, 120_000, 0), i == 0 ? 0 : eta);
            _classRowIs(2, 2, none, 0);
            assertEq(_t().confTaxClass(1).version, i + 1);
            assertEq(_t().confTaxClass(2).version, 1);
            vm.warp(eta);
        }
        _retire(1);
        vm.warp(eta + NOTICE);
        assertEq(_t().liveTaxClassCount(), 2, "retired");
        assertEq(_t().confTaxClass(1).version, 2);
        _classRowIs(1, 1, _terms(1, 100_000, 0, 100_000, 0), at);
        _classRowIs(1, 2, _terms(1, 120_000, 0, 120_000, 0), eta);
        uint8[4] memory unknown = [0, 4, 17, 255];
        for (uint256 i; i < 4; ++i) {
            _classRowIs(unknown[i], 0, none, 0);
            _classRowIs(unknown[i], 1, none, 0);
        }
    }

    // ------------------------------------------------------------------ `minAmt` (PTX-0005)

    function _min(uint64 v) internal {
        bytes32 c = _word();
        vm.prank(_s.issuer);
        _t().setConfMinAmt(v, c);
    }

    function _minIs(uint64 v, uint64 p, uint64 eta) internal view {
        (uint64 a, uint64 b, uint64 e,) = _t().confMinAmt();
        assertEq(abi.encode(a, b, e), abi.encode(v, p, eta), "confMinAmt()");
    }

    function test_minAmt_zeroAtCreation() public view {
        _minIs(0, 0, 0);
    }

    function test_minAmt_raise_waits() public {
        _notice(NOTICE);
        uint64 eta = uint64(block.timestamp) + NOTICE;
        vm.expectEmit(_s.token);
        emit IConfidentialTax.ConfMinAmtSet(0, 100, eta);
        _min(100);
        _minIs(0, 100, eta);
        vm.warp(eta - 1);
        _minIs(0, 100, eta);
        vm.warp(eta);
        _minIs(100, 0, 0);
    }

    function test_minAmt_lower_atOnce_clearsPending() public {
        _notice(NOTICE);
        _min(100);
        vm.warp(block.timestamp + NOTICE);
        _min(200);
        vm.expectEmit(_s.token);
        emit IConfidentialTax.ConfMinAmtSet(100, 100, 0);
        _min(100); // not above the one in force: at once, the raise cancelled
        _minIs(100, 0, 0);
        _min(40);
        _minIs(40, 0, 0);
        vm.warp(block.timestamp + NOTICE);
        _minIs(40, 0, 0);
    }

    function test_minAmt_maturedPendingFolds() public {
        _notice(NOTICE);
        _min(100);
        vm.warp(block.timestamp + NOTICE);
        _min(60); // below the matured 100, above the 0 before it
        _minIs(60, 0, 0);
        _min(100);
        vm.warp(block.timestamp + NOTICE);
        _min(150);
        _minIs(100, 150, uint64(block.timestamp) + NOTICE);
    }

    function test_minAmt_aboveMaxShielded_refused() public {
        uint64 max = _s.maxShielded;
        bytes32 c = _word();
        vm.prank(_s.issuer);
        vm.expectRevert(IConfidentialTax.ConfTaxTermsInvalid.selector);
        _t().setConfMinAmt(max + 1, c);
        _min(max);
        _minIs(max, 0, 0);
    }

    function test_minAmt_missingRole() public {
        bytes32 c = _word();
        for (uint8 b = FEE_MIN; b <= ACCOUNT; ++b) {
            address h = address(new Holder());
            _grantTo(b, nid(h));
            vm.prank(h);
            vm.expectRevert(abi.encodeWithSelector(IGovernance.MissingRole.selector, TAX, nid(h)));
            _t().setConfMinAmt(1, c);
        }
        _min(1); // control: the holder of bit 23
    }

    function test_minAmt_wrongChainWord() public {
        bytes32 c = _word();
        vm.startPrank(_s.issuer);
        vm.expectRevert(abi.encodeWithSelector(IAdmin.ChainUidMismatch.selector, c, bytes32(0)));
        _t().setConfMinAmt(1, 0);
        _t().setConfMinAmt(1, c);
        vm.stopPrank();
    }

    function test_minAmt_changeLeavesClasses() public {
        _one();
        _t1(2, 80_000);
        bytes memory before = abi.encode(_t().confTaxClasses());
        _min(100);
        vm.warp(block.timestamp + NOTICE);
        assertEq(abi.encode(_t().confTaxClasses()), before);
    }

    /// The creation config is the built one: the encoding of `ConfidentialConfig` that every client holds, and no slot of
    /// the configuration is written by a creation (R25).
    function test_configUnchanged() public {
        assertEq(
            keccak256(abi.encode(_taxCfg().conf)),
            keccak256(abi.encode(_plainCfg().conf)),
            "no field of the taxed payment in the config"
        );
        IFactoryToken.ConfidentialConfig memory empty;
        // 38 words: the offset, the 18 fields (`pqzProofCarry` the last before the pools, CTR-PQZ-0082: one struct for every kind,
        // refused if not 0 on any kind but the four PQZ ones, `PoolConfigField.t.sol`), the empty key, and the two pool
        // properties of 10 and 8 words
        assertEq(abi.encode(empty).length, 38 * 32, "the built encoding");
        for (uint256 i = 9; i <= 11; ++i) {
            assertEq(vm.load(_s.token, bytes32(uint256(REGULATED_SLOT) + i)), 0);
        }
    }

    function _disable(uint8 bit) internal {
        bytes32 c = _word();
        vm.prank(_s.admin);
        _gov().disableFeature(bit, c);
    }

    function _notSet(uint8 bit, address who, bytes memory cd) internal {
        vm.prank(who);
        vm.expectRevert(abi.encodeWithSelector(IGovernance.FeatureNotSet.selector, bit));
        (bool ok,) = _s.token.call(cd);
        ok;
    }

    /// PTX-0014: feature 23 off (disabled, and never set): each setter bit 23 holds is refused; the stored terms stay readable.
    function test_feature23_off_settersRefused() public {
        _one();
        _min(9);
        bytes memory before = abi.encode(_t().confTaxClasses());
        bytes32 c = _word();
        bytes[] memory cds = new bytes[](5);
        cds[0] = abi.encodeCall(IConfidentialTax.setConfTaxClass, (1, 1, 1, 0, false, 0, c));
        cds[1] = abi.encodeCall(IConfidentialTax.setConfTaxClass, (2, 1, 1, 0, false, 0, c));
        cds[2] = abi.encodeCall(IConfidentialTax.retireConfTaxClass, (1, c));
        cds[3] = abi.encodeCall(IConfidentialTax.setConfMinAmt, (0, c));
        cds[4] = cds[3];
        cds[4] = abi.encodeCall(IConfidentialTax.setConfTaxAccount, (_s.p[0], c));
        for (uint256 i; i < cds.length; ++i) {
            uint256 snap = vm.snapshotState();
            vm.prank(_s.issuer);
            (bool ok,) = _s.token.call(cds[i]);
            assertTrue(ok, "control: feature 23 on");
            vm.revertToState(snap);
        }
        _disable(TAX);
        for (uint256 i; i < cds.length; ++i) {
            _notSet(TAX, _s.issuer, cds[i]);
        }
        assertEq(abi.encode(_t().confTaxClasses()), before, "readable");
        IFactoryToken.TokenConfig memory f = _taxCfg();
        (f.features, f.reg.taxRecipient) = (f.features & ~(uint256(1) << TAX), 0);
        _use(f, "never");
        cds[3] = abi.encodeCall(IConfidentialTax.setConfMinAmt, (0, _word()));
        _notSet(TAX, _s.issuer, cds[3]);
        assertEq(_t().confTaxClasses().length, 0);
    }

    /// PTX-0014: what was announced before the disable matures at its `eta` and can no longer be cancelled.
    function test_feature23_off_pendingMatures() public {
        _one();
        _t1(2, 80_000);
        uint64 eta = uint64(block.timestamp) + NOTICE;
        _t1(1, 120_000);
        _retire(2);
        _min(50);
        uint256 snap = vm.snapshotState();
        _t1(1, 100_000); // the control without the disable cancels each by its setter
        _t1(2, 80_000);
        _min(0);
        vm.warp(eta);
        _is(_t().confTaxClass(1).terms, _terms(1, 100_000, 0, 100_000, 0), "control");
        assertEq(_t().liveTaxClassCount(), 2, "control");
        _minIs(0, 0, 0);
        vm.revertToState(snap);
        _disable(TAX);
        bytes32 c = _word();
        _notSet(TAX, _s.issuer, abi.encodeCall(IConfidentialTax.setConfTaxClass, (1, 1, 100_000, 0, false, 0, c)));
        _notSet(TAX, _s.issuer, abi.encodeCall(IConfidentialTax.setConfTaxClass, (2, 1, 80_000, 0, false, 0, c)));
        _notSet(TAX, _s.issuer, abi.encodeCall(IConfidentialTax.setConfMinAmt, (0, c)));
        vm.warp(eta - 1);
        _shows(1, _terms(1, 100_000, 0, 100_000, 0), _terms(1, 120_000, 0, 120_000, 0), eta, 0);
        assertEq(_t().liveTaxClassCount(), 2);
        _minIs(0, 50, eta);
        vm.warp(eta);
        _shows(1, _terms(1, 120_000, 0, 120_000, 0), none, 0, 0);
        assertEq(_t().liveTaxClassCount(), 1, "class 2 retired");
        _minIs(50, 0, 0);
    }

    function test_minAmt_feature23_off_frozen() public {
        _notice(NOTICE);
        _min(100);
        vm.warp(block.timestamp + NOTICE);
        _disable(TAX);
        _notSet(TAX, _s.issuer, abi.encodeCall(IConfidentialTax.setConfMinAmt, (0, _word())));
        _minIs(100, 0, 0);
    }

    // ------------------------------------------------------------------ the fee floors (PTX-0007, bit 33)

    address internal feeHolder;

    /// `setConfFeeFloors` by a holder of bit 33 alone.
    function _floors(uint32 rate, uint64 floor) internal {
        if (feeHolder == address(0)) {
            feeHolder = address(0xFEE1);
            _grantTo(FEE_MIN, nid(feeHolder));
        }
        bytes32 c = _word();
        vm.prank(feeHolder);
        _t().setConfFeeFloors(rate, floor, c);
    }

    function _floorsAre(uint32 r, uint64 f, uint32 pr, uint64 pf, uint64 eta) internal view {
        (uint32 a, uint64 b, uint32 d, uint64 e, uint64 g,) = _t().confFeeFloors();
        assertEq(abi.encode(a, b, d, e, g), abi.encode(r, f, pr, pf, eta), "confFeeFloors()");
    }

    function test_feeFloor_raise_waits() public {
        _floorsAre(0, 0, 0, 0, 0); // at creation
        _notice(NOTICE);
        _floors(0, 0);
        uint64 eta = uint64(block.timestamp) + NOTICE;
        vm.expectEmit(_s.token);
        emit IConfidentialTax.ConfFeeFloorsSet(0, 0, 0, 5, eta);
        _floors(0, 5);
        _floorsAre(0, 0, 0, 5, eta);
        vm.warp(eta - 1);
        _floorsAre(0, 0, 0, 5, eta);
        vm.warp(eta);
        _floorsAre(0, 5, 0, 0, 0);
        _floors(10, 0); // one floor for the other raises the rate: it waits, the pair in force whole until then
        _floorsAre(0, 5, 10, 0, eta + NOTICE);
        vm.warp(eta + NOTICE);
        _floorsAre(10, 0, 0, 0, 0);
        _floors(11, 0);
        _floorsAre(10, 0, 11, 0, eta + 2 * NOTICE);
    }

    function test_feeFloor_lower_atOnce() public {
        _notice(NOTICE);
        _floors(0, 5);
        vm.warp(block.timestamp + NOTICE);
        _floors(0, 9);
        vm.expectEmit(_s.token);
        emit IConfidentialTax.ConfFeeFloorsSet(0, 5, 0, 4, 0);
        _floors(0, 4);
        _floorsAre(0, 4, 0, 0, 0);
        vm.warp(block.timestamp + NOTICE);
        _floorsAre(0, 4, 0, 0, 0); // the raise to 9 was cancelled
    }

    function test_feeFloor_bothNonZero_refused() public {
        _floors(0, 0);
        uint64 max = _s.maxShielded;
        bytes32 c = _word();
        bytes4 e = IConfidentialTax.FeeFloorInvalid.selector;
        vm.startPrank(feeHolder);
        vm.expectRevert(e);
        _t().setConfFeeFloors(1, 1, c);
        vm.expectRevert(e);
        _t().setConfFeeFloors(PPM + 1, 0, c);
        vm.expectRevert(e);
        _t().setConfFeeFloors(0, max + 1, c);
        _t().setConfFeeFloors(PPM, 0, c); // controls: each alone, at its bound
        _t().setConfFeeFloors(0, max, c);
        vm.stopPrank();
    }

    function test_feeFloor_missingRole() public {
        bytes32 c = _word();
        address h = address(new Holder());
        _grantTo(ACCOUNT, nid(h));
        vm.prank(h);
        vm.expectRevert(abi.encodeWithSelector(IGovernance.MissingRole.selector, FEE_MIN, nid(h)));
        _t().setConfFeeFloors(0, 1, c);
        _floors(0, 1); // control
        vm.prank(feeHolder);
        vm.expectRevert(abi.encodeWithSelector(IAdmin.ChainUidMismatch.selector, c, bytes32(0)));
        _t().setConfFeeFloors(0, 1, 0);
    }

    function test_feeFloor_bit23HolderRefused() public {
        bytes32 c = _word();
        assertTrue(_gov().hasRole(TAX, nid(_s.issuer)));
        vm.prank(_s.issuer);
        vm.expectRevert(abi.encodeWithSelector(IGovernance.MissingRole.selector, FEE_MIN, nid(_s.issuer)));
        _t().setConfFeeFloors(0, 1, c);
        _floors(0, 1); // control
        vm.prank(feeHolder);
        vm.expectRevert(abi.encodeWithSelector(IGovernance.MissingRole.selector, TAX, nid(feeHolder)));
        _t().setConfTaxClass(1, 1, 1, 0, false, 0, c);
    }

    /// PTX-0014: feature 33 off: the setter is refused, the floors in force stay, a pending raise matures at its `eta`.
    function test_feature33_off_floorsFrozen_feeLegChecked() public {
        _notice(NOTICE);
        _floors(0, 5);
        vm.warp(block.timestamp + NOTICE);
        _floors(0, 9);
        uint64 eta = uint64(block.timestamp) + NOTICE;
        _disable(FEE_MIN);
        _notSet(FEE_MIN, feeHolder, abi.encodeCall(IConfidentialTax.setConfFeeFloors, (0, 0, _word())));
        _floorsAre(0, 5, 0, 9, eta);
        vm.warp(eta);
        _floorsAre(0, 9, 0, 0, 0);
    }

    // ------------------------------------------------------------------ the tax account (PTX-0008, bits 23 and 34)

    address internal mapHolder;

    /// `setTaxAccountOf` by a contract holder of bit 34 alone.
    function _map(bytes32 seller, bytes32 account) internal {
        if (mapHolder == address(0)) {
            mapHolder = address(new Holder());
            _grantTo(ACCOUNT, nid(mapHolder));
        }
        bytes32 c = _word();
        vm.prank(mapHolder);
        _t().setTaxAccountOf(seller, account, c);
    }

    function _mapRefused(bytes memory err, address who, bytes32 seller, bytes32 account) internal {
        bytes32 c = _word();
        vm.prank(who);
        vm.expectRevert(err);
        _t().setTaxAccountOf(seller, account, c);
    }

    function test_taxAccount_defaultWhenUnset() public {
        assertEq(_t().confTaxAccount(), 0, "0 at creation");
        assertEq(_t().taxAccountOf(_s.p[0]), 0);
        vm.expectEmit(_s.token);
        emit IConfidentialTax.ConfTaxAccountSet(0, _s.p[2]);
        _default();
        assertEq(_t().confTaxAccount(), _s.p[2]);
        assertEq(_t().taxAccountOf(_s.p[0]), _s.p[2]);
        assertEq(_t().taxAccountOf(_s.p[1]), _s.p[2]);
    }

    function test_taxAccount_entryWins() public {
        _default();
        _map(_s.p[0], _s.p[2]); // the holder granted
        vm.expectEmit(_s.token);
        emit IConfidentialTax.TaxAccountOfSet(_s.p[0], _s.p[2], _s.p[3]);
        _map(_s.p[0], _s.p[3]); // at once
        assertEq(_t().taxAccountOf(_s.p[0]), _s.p[3]);
        assertEq(_t().taxAccountOf(_s.p[1]), _s.p[2], "another seller");
        assertEq(_t().confTaxAccount(), _s.p[2]);
    }

    function test_taxAccount_zeroReturnsToDefault() public {
        _default();
        _map(_s.p[0], _s.p[3]);
        _map(_s.p[0], 0);
        assertEq(_t().taxAccountOf(_s.p[0]), _s.p[2]);
    }

    /// Each account that is not a valid one, for both setters; the control is party 3, one change apart.
    function test_taxAccount_invalid() public {
        IFactoryToken.TokenConfig memory f = _taxCfg();
        f.features |= uint256(1) << GovernanceBits.KYC;
        (f.reg.complianceRegistry, f.reg.deniedFlags) = _denyList();
        _use(f, "invalid");
        _map(_s.p[1], _s.p[3]);
        bytes32[] memory bad = _badAccounts();
        bytes32 c = _word();
        for (uint256 i; i <= bad.length; ++i) {
            bytes32 a = i == bad.length ? _s.p[0] : bad[i]; // last, the seller itself
            bytes memory e = abi.encodeWithSelector(IConfidentialTax.TaxAccountInvalid.selector, a);
            _mapRefused(e, mapHolder, _s.p[0], a);
            if (i == bad.length) break; // which is a valid default
            vm.prank(_s.issuer);
            vm.expectRevert(e);
            _t().setConfTaxAccount(a, c);
        }
        _doFreeze(_s.p[4]);
        _doDeny(_s.p[5]);
        bytes[2] memory errs = [
            abi.encodeWithSelector(IRegulatedToken.Frozen.selector, _s.p[4]),
            abi.encodeWithSelector(IRegulatedToken.NotEligible.selector, _s.p[5], uint8(0))
        ];
        for (uint256 i; i < 2; ++i) {
            _mapRefused(errs[i], mapHolder, _s.p[0], _s.p[4 + i]);
            vm.prank(_s.issuer);
            vm.expectRevert(errs[i]);
            _t().setConfTaxAccount(_s.p[4 + i], c);
        }
        assertEq(_t().taxAccountOf(_s.p[0]), 0, "nothing was set");
        _map(_s.p[0], _s.p[3]); // controls
        vm.prank(_s.issuer);
        _t().setConfTaxAccount(_s.p[0], c);
    }

    function test_taxAccount_bit34Only() public {
        _default();
        bytes32 c = _word();
        address h = address(new Holder());
        _grantTo(FEE_MIN, nid(h));
        _grantTo(TAX, nid(h));
        _mapRefused(abi.encodeWithSelector(IGovernance.MissingRole.selector, ACCOUNT, nid(h)), h, _s.p[0], _s.p[3]);
        _mapRefused(
            abi.encodeWithSelector(IGovernance.MissingRole.selector, ACCOUNT, nid(address(0xE0A))),
            address(0xE0A),
            _s.p[0],
            _s.p[3]
        );
        // an EOA holds the bit at level 0 and still acts after a raise; the grant itself is then refused
        _grantTo(ACCOUNT, nid(address(0xE0A)));
        _level(2);
        vm.prank(address(0xE0A));
        _t().setTaxAccountOf(_s.p[0], _s.p[3], c);
        vm.prank(_s.admin);
        vm.expectRevert(abi.encodeWithSelector(IGovernance.RoleNotContract.selector, ACCOUNT, nid(address(0xE0A))));
        _gov().grantRole(ACCOUNT, nid(address(0xE0A)), c);
        _map(_s.p[0], _s.p[3]); // control: a contract holder, and an `msig` UA (`test_bit34_msigGrant`)
        vm.prank(mapHolder);
        vm.expectRevert(abi.encodeWithSelector(IAdmin.ChainUidMismatch.selector, c, bytes32(0)));
        _t().setTaxAccountOf(_s.p[0], 0, 0);
    }

    function test_taxAccount_bit34CannotSetClassOrDefault() public {
        _default();
        _map(_s.p[0], _s.p[3]);
        bytes32 c = _word();
        bytes memory e = abi.encodeWithSelector(IGovernance.MissingRole.selector, TAX, nid(mapHolder));
        vm.startPrank(mapHolder);
        vm.expectRevert(e);
        _t().setConfTaxAccount(_s.p[3], c);
        vm.expectRevert(e);
        _t().setConfTaxClass(1, 1, 1, 0, false, 0, c);
        vm.stopPrank();
        _t1(1, 1); // control: the holder of bit 23
    }

    function _limited(uint32 maxUses, uint64 validUntil) internal {
        mapHolder = address(new Holder());
        IGovernance.GrantTerms memory t = _terms();
        (t.maxUses, t.validUntil) = (maxUses, validUntil);
        _setGrant(ACCOUNT, nid(mapHolder), t);
    }

    function test_taxAccount_limitedGrant_maxUses() public {
        _limited(2, 0);
        _map(_s.p[0], _s.p[3]);
        _map(_s.p[1], _s.p[3]); // two different sellers: no scope
        _mapRefused(abi.encodeWithSelector(IGovernance.GrantExhausted.selector, uint8(5)), mapHolder, _s.p[0], 0);
        _limited(3, 0); // control
        _map(_s.p[0], _s.p[4]);
        _map(_s.p[1], _s.p[4]);
        _map(_s.p[0], 0);
    }

    function test_taxAccount_limitedGrant_validUntil() public {
        uint64 until = uint64(block.timestamp + 1 days);
        _limited(0, until);
        vm.warp(until);
        _map(_s.p[0], _s.p[3]);
        vm.warp(until + 1);
        _mapRefused(
            abi.encodeWithSelector(IGovernance.GrantExpired.selector, ACCOUNT, nid(mapHolder)), mapHolder, _s.p[0], 0
        );
    }

    function test_class_withoutDefaultAccount_refused() public {
        _map(_s.p[0], _s.p[3]); // a seller's entry is no default
        _classRefused(abi.encodeWithSelector(IConfidentialTax.ConfTaxTermsInvalid.selector), 1, 1, 1, 0, false, 0);
        _default();
        _t1(1, 1);
    }

    function test_defaultAccount_zeroWhileClassExists_refused() public {
        _default();
        bytes32 c = _word();
        vm.startPrank(_s.issuer);
        _t().setConfTaxAccount(0, c); // control: no class yet
        _t().setConfTaxAccount(_s.p[2], c);
        vm.stopPrank();
        _t1(1, 1);
        vm.startPrank(_s.issuer);
        vm.expectRevert(abi.encodeWithSelector(IConfidentialTax.TaxAccountInvalid.selector, bytes32(0)));
        _t().setConfTaxAccount(0, c);
        _t().setConfTaxAccount(_s.p[3], c); // another account is fine
        vm.stopPrank();
    }

    /// An id once added counts for good: with one retired class only, the default still cannot go back to 0.
    function test_defaultAccount_zeroWithRetiredClassOnly_refused() public {
        _default();
        _notice(0);
        _t1(1, 1);
        _retire(1);
        assertEq(_t().liveTaxClassCount(), 0);
        bytes32 c = _word();
        vm.prank(_s.issuer);
        vm.expectRevert(abi.encodeWithSelector(IConfidentialTax.TaxAccountInvalid.selector, bytes32(0)));
        _t().setConfTaxAccount(0, c);
        assertEq(_t().confTaxAccount(), _s.p[2]);
    }

    /// PTX-0014: feature 34 off: the per-seller setter is refused, the entries stay in force.
    function test_feature34_off_mappingFrozen_taxStillPaid() public {
        _default();
        _map(_s.p[0], _s.p[3]);
        _disable(ACCOUNT);
        _notSet(ACCOUNT, mapHolder, abi.encodeCall(IConfidentialTax.setTaxAccountOf, (_s.p[0], bytes32(0), _word())));
        _notSet(ACCOUNT, mapHolder, abi.encodeCall(IConfidentialTax.setTaxAccountOf, (_s.p[1], _s.p[3], _word())));
        assertEq(_t().taxAccountOf(_s.p[0]), _s.p[3]);
        assertEq(_t().taxAccountOf(_s.p[1]), _s.p[2]);
    }
}
