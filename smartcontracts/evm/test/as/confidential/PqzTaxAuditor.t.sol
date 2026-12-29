// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzTaxFixture} from "./PqzTaxFixture.sol";
import {noVerdict} from "../../pqz/helpers/PqzVerdicts.sol";
import {nid} from "../../helpers/Ids.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {IPqzTaxedPayment} from "../../../src/pqz/IPqzTaxedPayment.sol";
import {IConfidentialToken} from "../../../src/confidential/IConfidentialToken.sol";
import {UACall} from "../../ua/UACall.sol";

/// @notice ABS-0001, ABS-0010, ABS-0015 on the PQZ taxed payment (ABS-0014 tests 1, 2, 4, 5, 6, 8 and 12): the named auditor on a
///         token with a list, its check against the main payee's or the sender's resolution, never the tax account's or the fee
///         payee's, and the record on both blobs. UNAUDITED.
abstract contract PqzTaxAuditorBase is PqzTaxFixture {
    address internal constant HOLDER = address(0xA0D);
    uint256 internal constant NS = 0xda865ec17214f25b93cdb133d719c79392c290a4b9089fd0bba156256c521500;
    uint256 internal constant TAXED = 27; // `taxedBlobs`, two words each (`test/v2/layout/namespaces.json`)
    bytes32 internal uid;
    bytes32 internal a1;
    bytes32 internal a2;

    function setUp() public override {
        super.setUp();
        _fresh("tax-list");
        uid = EnvKit.codeUidOf(address(tok));
        vm.prank(ownerA);
        tok.grantRole(GovernanceBits.AUDITOR, nid(HOLDER), uid);
        (a1, a2) = (_pqzUA(_pk(41), 41), _pqzUA(_pk(42), 42));
        _enrol(a1);
        _enrol(a2);
    }

    function _taxCfg() internal view override returns (IFactoryToken.TokenConfig memory c) {
        c = super._taxCfg();
        c.features |= uint256(1) << GovernanceBits.AUDITOR;
    }

    function _enrol(bytes32 a) internal {
        vm.prank(HOLDER);
        tok.enrolAuditorUA(a, _pqAuth(), uid);
    }

    function _own(bytes32 ua, bytes32 a) internal {
        vm.prank(HOLDER);
        tok.setUaAuditor(ua, a, uid);
    }

    function _named(IPqzTaxedPayment.PqzPayWithTaxArgs memory t, bytes32 a, uint64 v, uint8 check)
        internal
        returns (bytes32)
    {
        return _tax().mtxConfidentialPayWithTax(t, a, v, check, PROOF, _pqAuth(), "", noVerdict());
    }

    /// Refused with `err` and no slot of the token written.
    function _no(IPqzTaxedPayment.PqzPayWithTaxArgs memory t, bytes32 a, uint64 v, uint8 check, bytes memory err)
        internal
    {
        IPqzTaxedPayment x = _tax();
        vm.record();
        vm.expectRevert(err);
        x.mtxConfidentialPayWithTax(t, a, v, check, PROOF, _pqAuth(), "", noVerdict());
        (, bytes32[] memory writes) = vm.accesses(address(tok));
        assertEq(writes.length, 0, "no state written");
    }

    function _notListed(bytes32 a) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IConfidentialToken.AuditorNotListed.selector, a);
    }

    function _notAssigned(bytes32 a, bytes32 resolved) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IConfidentialToken.AuditorNotAssigned.selector, a, resolved);
    }

    /// Both blobs' records of `ref`: the view, and the second word written for a list auditor alone.
    function _record(bytes32 ref, bytes32 auditor, bool shared, uint8 check, uint32 epoch) internal view {
        (address main, IPqzTaxedPayment.TaxedBlobView memory v,) = _tax().taxedEntry(ref);
        assertEq(
            abi.encode(v.auditorUA, v.shared, v.auditorCheck, v.auditorEpoch), abi.encode(auditor, shared, check, epoch)
        );
        assertEq(v.part, 1);
        IPqzTaxedPayment.TaxedBlobView memory f = _tax().taxedBlob(v.other);
        assertEq(
            abi.encode(f.auditorUA, f.shared, f.auditorCheck, f.auditorEpoch), abi.encode(auditor, shared, check, epoch)
        );
        assertEq(f.part, 2);
        bytes32 word = shared ? bytes32(0) : auditor;
        assertEq(_second(main), word, "the main blob's second word");
        assertEq(_second(v.other), word, "the fee blob's second word");
        assertEq(tok.auditorUAOf(ref), auditor, "the entry's");
    }

    function _second(address blob) internal view returns (bytes32) {
        return vm.load(address(tok), bytes32(uint256(keccak256(abi.encode(blob, NS + TAXED))) + 1));
    }

    /// Any listed auditor under flag 0, on the statement with its key; one off the list refused, before the proof.
    function test_flag0_listed() public {
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, true, true, 1);
        bytes memory st = _tax().taxStatement(t, a1, 0, 0, 0);
        bytes memory shared = _tax().taxStatement(t, aud, 0, 0, 0);
        assertEq(st.length, shared.length);
        assertTrue(keccak256(st) != keccak256(shared), "the auditor's key is in the statement");
        _no(t, carol, 0, 0, _notListed(carol));
        vm.prank(HOLDER);
        tok.disableAuditor(a1, uid);
        _no(t, a1, 0, 0, _notListed(a1));
        vm.prank(HOLDER);
        tok.enableAuditor(a1, uid);
        vm.expectCall(PQZ, abi.encodePacked(uint8(16), uint32(st.length), st, PROOF));
        _record(_named(t, a1, 0, 0), a1, false, 0, 0);
        _record(_named(_pay(false, true, true, 2), aud, 0, 0), aud, true, 0, 0);
    }

    /// Flag 1 asks the sender's auditor, flag 2 the main payee's; the tax account's and the fee payee's are neither's.
    function test_flags_sides() public {
        _own(carol, a1);
        _own(feeUA, a1);
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, true, true, 1);
        _no(t, a1, 0, 1, _notAssigned(a1, aud));
        _no(t, a1, 0, 2, _notAssigned(a1, aud));
        _record(_named(t, aud, 0, 2), aud, true, 2, 0);
        _own(bob, a2);
        t = _pay(false, true, true, 2);
        _no(t, aud, 0, 2, _notAssigned(aud, a2));
        _no(t, a1, 0, 2, _notAssigned(a1, a2));
        _record(_named(t, a2, 0, 2), a2, false, 2, 0);
        _own(alice, a1);
        t = _pay(false, true, true, 3);
        _no(t, a2, 0, 1, _notAssigned(a2, a1));
        _record(_named(t, a1, 0, 1), a1, false, 1, 0);
        _no(
            _pay(false, true, true, 4),
            a1,
            0,
            3,
            abi.encodeWithSelector(IConfidentialToken.BadAuditorCheck.selector, uint8(3))
        );
    }

    /// Between signing and landing: the auditor's key rotated, the shared auditor replaced; each refused, then rebuilt.
    function test_movedBeforeTheLanding() public {
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, true, true, 1);
        reg.setPqzKey(a1, 1, _pk(51), keccak256(hex"aa"), UACall.sig(new bytes(3309)));
        reg.storePqzPop(a1, 1, hex"aa");
        _no(t, a1, 0, 0, abi.encodeWithSelector(IPqzToken.AuditorKeyMoved.selector, a1, uint64(0), uint64(1)));
        _record(_named(t, a1, 1, 0), a1, false, 0, 0);
        t = _pay(false, true, true, 2);
        vm.prank(HOLDER);
        tok.setAuditorUA(a2, 1, _pqAuth(), uid);
        _no(t, aud, 0, 0, _notListed(aud));
        _record(_named(t, a2, 0, 1), a2, true, 1, 1);
    }

    /// The named auditor as the sender, the payee, the tax account and the fee payee, each on the list.
    function test_namedAuditorAsParty_refused() public {
        bytes32[4] memory who = [alice, bob, carol, feeUA];
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, true, true, 1);
        for (uint256 i; i < 4; ++i) {
            _enrol(who[i]);
            _no(t, who[i], 0, 0, abi.encodeWithSelector(IPqzToken.AuditorAsParty.selector, who[i]));
        }
        _named(t, a1, 0, 0);
    }

    /// Without the copies each of the three words is refused; with none of them the payment lands and records no auditor.
    function test_copiesOff_threeZeroWords() public {
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, true, false, 1);
        bytes memory off = abi.encodeWithSelector(IPqzToken.AuditorForbidden.selector);
        _no(t, a1, 0, 0, off);
        _no(t, 0, 1, 0, off);
        _no(t, 0, 0, 1, off);
        (, IPqzTaxedPayment.TaxedBlobView memory v,) = _tax().taxedEntry(_named(t, 0, 0, 0));
        assertEq(abi.encode(v.auditorOn, v.auditorUA, v.shared, v.auditorCheck), abi.encode(false, 0, false, 0));
    }
}

contract PqzTaxAuditor12Test is PqzTaxAuditorBase {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }
}

contract PqzTaxAuditor13Test is PqzTaxAuditorBase {
    function _isWrapped() internal pure override returns (bool) {
        return true;
    }
}
