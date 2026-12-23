// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {ZetherRegFixture} from "./ZetherRegFixture.sol";
import {ConfTaxSuite} from "./ConfTaxSuite.sol";
import {NormalZetherToken} from "../../../src/zether/NormalZetherToken.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {UAKinds} from "../../../src/ua/UAKinds.sol";
import {UACall} from "../../ua/UACall.sol";
import {ZetherKeys} from "../../zether/helpers/ZetherKeys.sol";
import {nid} from "../../helpers/Ids.sol";

/// The configuration of the taxed confidential payment on kinds 10 and 11 (spec 2026-12-22-zether-taxed-payment.md §5.1): the
/// suite of `ConfTaxLib` over a real token of the kind, a tax account being a registered Zether UA. UNAUDITED.
abstract contract ZetherTaxConfigBase is ZetherRegFixture, ConfTaxSuite {
    function setUp() public override {
        super.setUp();
        _s.factory = factory;
        (_s.kind, _s.baseKind) = (_kind(), IOpenFactory.TokenKind.NORMAL_ZETHER);
        (_s.registry, _s.admin, _s.issuer) = (address(reg), ownerA, issuer);
        (_s.p[0], _s.p[1], _s.p[2], _s.p[3]) = (aId, bId, cId, dId);
        for (uint256 i = 4; i < 6; ++i) {
            _s.p[i] = ZetherTypes.UA.unwrap(_user(0xE00 + i, address(uint160(0xE00 + i))).ua);
        }
        _use(_taxCfg(), "conf-tax");
        _s.maxShielded = uint64(tok.maxDecryptableShielded());
    }

    function _plainCfg() internal view override returns (IFactoryToken.TokenConfig memory) {
        return _regCfg(true, uint256(1) << 40);
    }

    function _baseCfg() internal view override returns (IFactoryToken.TokenConfig memory) {
        return _cfg(true, uint256(1) << 40);
    }

    function _use(IFactoryToken.TokenConfig memory c, bytes32 salt_) internal override {
        tok = NormalZetherToken(factory.createToken(_kind(), 1, abi.encode(c), salt_));
        _s.token = address(tok);
    }

    function _doFreeze(bytes32 a) internal override {
        _freeze(a);
    }

    function _doDeny(bytes32 a) internal override {
        _attestDenied(a);
    }

    function _denyList() internal view override returns (address, uint64) {
        return (address(creg), SANCTIONED);
    }

    function _badAccounts() internal override returns (bytes32[] memory bad) {
        bad = new bytes32[](6);
        bad[0] = nid(address(0xE0A)); // no Zether key
        bad[1] = _signingUa();
        bad[2] = ZetherTypes.UA.unwrap(_user(X_AUD, address(0xE0B)).ua); // the auditor key's own UA, registered
        bad[3] = nid(address(tok));
        bad[4] = nid(MetaTxLib.UA_POOL);
        bad[5] = nid(MetaTxLib.SHIELD_POOL);
    }

    /// A registered `schnorr-bn254` UA (SIGNING, not a Zether kind).
    function _signingUa() internal returns (bytes32 s) {
        uint256 x = 0xBEEF1;
        bytes memory y = ZetherKeys.pub(x, false);
        s = reg.uaOf(UAKinds.SCHNORR_BN254, y);
        bytes32 pd = UAKinds.registrationDigest(s, UAKinds.SCHNORR_BN254, 0, UAKinds.kemRecordHash(s, 0, ""), 0);
        UACall.register(
            reg,
            UAKinds.SCHNORR_BN254,
            y,
            UACall.attrs("", 0, ""),
            ZetherKeys.sign(
                "scaas.ua.schnorr.v1", x, reg.uaMessage(UAKinds.SCHNORR_BN254, UAKinds.PURPOSE_POP_V2, pd), false
            ),
            ""
        );
        assertTrue(UAKinds.isSigning(reg.kindOf(s)), "a SIGNING kind");
    }

    /// `ConfidentialConfig` and the create rows are the built ones; no slot of the configuration is written by a creation.
    function test_configUnchanged_kinds10_11() public {
        test_configUnchanged();
    }

    function test_bits33_34_inMask_kinds10_11() public {
        test_bit34_kinds();
        assertEq(uint8(_s.kind), _isWrapped() ? 11 : 10);
    }

    function test_bit34_msigHolder_kinds10_11() public {
        test_bit34_msigGrant();
    }

    /// Without an auditor key there is no UA to compare with: the check is the registry's alone.
    function test_taxAccount_noAuditor() public {
        IFactoryToken.TokenConfig memory c = _regCfg(false, uint256(1) << 40);
        c.grantDelay = 0;
        c.features |= (uint256(1) << TAX) | (uint256(1) << ACCOUNT);
        c.reg.taxRecipient = TAX_TO;
        _use(c, "no-auditor");
        bytes32 aud = ZetherTypes.UA.unwrap(_user(X_AUD, address(0xE0B)).ua);
        bytes32 w = _word();
        vm.prank(_s.issuer);
        _t().setConfTaxAccount(aud, w);
        assertEq(_t().confTaxAccount(), aud);
    }
}

contract ZetherTaxConfig10Test is ZetherTaxConfigBase {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }
}

contract ZetherTaxConfig11Test is ZetherTaxConfigBase {
    function _isWrapped() internal pure override returns (bool) {
        return true;
    }
}
