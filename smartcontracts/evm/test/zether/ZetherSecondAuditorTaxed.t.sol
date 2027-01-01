// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Test.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IConfidentialToken} from "../../src/confidential/IConfidentialToken.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {IGovernance} from "../../src/governance/IGovernance.sol";
import {IMetaTx} from "../../src/metatx/IMetaTx.sol";
import {IConfidentialTax, IRegulatedToken} from "../../src/regulated/IRegulatedToken.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {ITransferDisclosure} from "../../src/zether/ITransferDisclosure.sol";
import {IZetherSecondAuditor, IZetherSecondAuditorTax} from "../../src/zether/IZetherSecondAuditor.sol";
import {IZetherTaxToken} from "../../src/zether/IZetherTaxToken.sol";
import {IZetherToken} from "../../src/zether/IZetherToken.sol";
import {ZetherTypes} from "../../src/zether/ZetherTypes.sol";
import {h, n as num} from "../metatx/NamedEntry.t.sol";
import {ZetherKeys} from "./helpers/ZetherKeys.sol";
import {ZetherSecondAuditorProver} from "./helpers/ZetherSecondAuditorProver.sol";
import {ITaxSecondSigned, T_TAX_PAY, ZetherTaxFixture, taxPayJson} from "./helpers/ZetherTaxFixture.sol";
import {ZetherTaxProver} from "./helpers/ZetherTaxProver.sol";
import {T_G1, T_LEG, typedDigest} from "./ZetherTyped.t.sol";

/// A taxed payment with a second auditor: `chloe`, registered, is C, with a copy of the payee's leg. UNAUDITED.
abstract contract ZetherSecondAuditorTaxKit is ZetherTaxFixture {
    uint256 internal constant X_C = 0xC410E;
    bytes32 internal constant INVOICE = keccak256("invoice");

    ZetherSecondAuditorProver internal prover2;
    User internal chloe;
    bytes32 internal cId2;

    function setUp() public virtual override {
        super.setUp();
        prover2 = new ZetherSecondAuditorProver();
        chloe = _user(X_C, address(0xC4));
        cId2 = ZetherTypes.UA.unwrap(chloe.ua);
    }

    function _s() internal view returns (IZetherSecondAuditorTax) {
        return IZetherSecondAuditorTax(address(tok));
    }

    function _both(Pay memory p)
        internal
        view
        returns (IZetherTaxToken.ZetherTaxPay memory t, IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs memory a)
    {
        return _both(p, cId2, chloe.y);
    }

    /// `p`'s call for C `ua` with the key `y`, without the proof.
    function _both(Pay memory p, bytes32 ua, bytes memory y)
        internal
        view
        returns (IZetherTaxToken.ZetherTaxPay memory t, IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs memory a)
    {
        t = _args(p);
        (bytes memory c, bytes memory d) = prover.audCopy(ver, y, p.n, _tAud(_sOf(p), 0));
        (a.cAud2, t.net.dAud) = (_zPoint(c, 0), _zPoint(d, 0));
        (a.auditorUA, a.auditorCheck, a.secondAuditorUA) = (_namedAud(t), audCheck, ua);
    }

    function _proof2(
        IZetherTaxToken.ZetherTaxPay memory t,
        IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs memory a,
        Pay memory p,
        uint256 bal,
        bytes32 binding
    ) internal view returns (bytes memory) {
        return prover2.proveTax(
            ver,
            taxVer.innerProduct(),
            _s().taxSecondAuditorStatement(t, a, binding),
            _witnessOf(p, bal),
            ZetherTaxProver.Rule(t.taxRateLo, t.taxFloor, t.taxRateHi, t.taxCap, t.minAmt, t.feeRateLo, t.feeFloor)
        );
    }
}

/// SAU-0012, SAU-0030 to SAU-0038 on the taxed payment (SAU-0080 rows 2, 5 to 9, 15, 23): `chloe` is C, with a copy of the
/// payee's leg. And the regulated hooks of the transfer with C, which kinds 2 and 3 do not have. UNAUDITED.
abstract contract ZetherSecondAuditorTaxedBase is ZetherSecondAuditorTaxKit {
    bytes internal constant REJECTED = abi.encodePacked(IZetherToken.ProofRejected.selector);
    uint256 internal constant X_L = 0x115ED;

    function _send(
        IZetherTaxToken.ZetherTaxPay memory t,
        IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs memory a,
        bytes memory proof
    ) internal returns (bytes32) {
        return _s().mtxConfidentialPayWithTaxSecondAuditor(t, a, proof);
    }

    /// The call is refused with `err` and the token writes nothing.
    function _no(
        IZetherTaxToken.ZetherTaxPay memory t,
        IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs memory a,
        bytes memory proof,
        bytes memory err
    ) internal {
        vm.record();
        vm.expectRevert(err);
        _send(t, a, proof);
        (, bytes32[] memory w) = vm.accesses(address(tok));
        assertEq(w.length, 0, "no state written");
    }

    function _reads(uint256 x, bytes memory c, bytes memory d, uint256 v) internal view returns (bool) {
        return keccak256(ver.g1Sub(c, ver.g1Mul(d, x))) == keccak256(ver.g1MulBase(v));
    }

    function _at(bytes memory b, uint256 i) internal pure returns (bytes memory) {
        return abi.encode(_zPoint(b, 17 + 128 * i));
    }

    // ------------------------------------------------------------------ what lands (rows 8, 9, 15)

    /// Each form: with and without the token's auditor's copies, with and without the fee leg, an envelope and a reference; the
    /// records from state alone, by C, by the parties and by the built readers.
    function test_lands_everyForm() public {
        _laterVersions();
        _kemRecords();
        for (uint256 k; k < 4; ++k) {
            uint256 snap = vm.snapshotState();
            audOut = k & 1 == 0;
            Pay memory p = k & 2 == 0 ? _pay(1000, 100) : _payFee(1000, 100, 5);
            if (k & 2 != 0) (p.payId, p.env[1], p.version[1], p.ben) = (INVOICE, _env1680(2), 4, cId);
            (IZetherTaxToken.ZetherTaxPay memory t, IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs memory a) =
                _both(p);
            bytes memory proof = _proof2(t, a, p, BAL, 0);
            vm.roll(block.number + 2);
            bytes32 ref = _send(t, a, proof);
            assertEq(ref, _ref(tok, alice, 0));
            _hold(BAL - 1100 - (k & 2 == 0 ? 0 : 5 + FEE), 1000, 100, k & 2 == 0 ? 0 : 5);
            _landed(p, t, ref, k & 1 != 0);
            vm.revertToState(snap);
        }
    }

    /// Each word changed and back: the class at version 3, the least amount at 2, the fee floors at 4 (PFS-0010).
    function _laterVersions() private {
        _class(1, 1, 90_000, 0, false, 0);
        _class(1, 1, 100_000, 0, false, 0);
        _minAmt(1);
        _minAmt(0);
        for (uint64 f = 5; f < 8; ++f) {
            _floors(0, f);
        }
        _floors(0, 5);
    }

    function _landed(Pay memory p, IZetherTaxToken.ZetherTaxPay memory t, bytes32 ref, bool copy) private view {
        IZetherSecondAuditor s = IZetherSecondAuditor(address(tok));
        IZetherSecondAuditor.SecondAuditorRecord memory r = s.secondAuditorOf(ref);
        assertEq(
            abi.encode(r),
            abi.encode(cId2, 0, copy, false, _legs(p), 3, block.number, p.payId),
            "C's record, the reference of the tax record"
        );
        assertEq(s.secondAuditorEntryAt(cId2, 0), ref);
        bytes memory e = s.secondAuditorEntry(ref);
        assertEq(e.length, 17 + 768 + 640 * (_legs(p) - 1));
        assertEq(uint8(e[16]), 3);
        assertTrue(_reads(X_C, _at(e, 5), _at(e, 4), p.n), "C: the payee's amount");
        assertEq(_reads(X_AUD, _at(e, 3), _at(e, 4), p.n), copy);
        assertTrue(_reads(taxU.x, _at(e, 7), _at(e, 8), p.tax), "the tax account");
        assertEq(keccak256(_at(e, 10)) == keccak256(new bytes(128)), !copy, "a leg without C's copy as its twin's");
        assertEq(s.secondAuditorMemo(ref), bytes.concat(t.salt, t.sealedMemo));
        assertEq(tok.entryAuditorUA(ref), 0, "the shared auditor: no word (ABS-0008)");
        _taxRecord(p, ref, copy);
        _builtViews(p, ref);
    }

    function _taxRecord(Pay memory p, bytes32 ref, bool copy) private view {
        IZetherTaxToken.TaxedEntry memory x = _s().secondAuditorTaxedEntry(ref);
        assertEq(x.fromUA, aId);
        assertEq(x.taxClass, p.class);
        assertEq(x.auditorOn, copy);
        assertEq(x.feeLeg, p.feeLeg);
        assertEq(x.payId, p.payId);
        assertEq(x.fee, p.ben == 0 ? 0 : FEE);
        assertEq(x.termsVersion, 3, "the terms it was proven against");
        assertEq(x.minAmtVersion, 2, "the least amount");
        assertEq(x.feeFloorsVersion, p.feeLeg ? 4 : 0, "the fee floors, with a fee leg alone");
        (bytes memory env, uint64 v) = _s().secondAuditorPayEnvelope(ref, 1);
        assertEq(env, p.env[1]);
        assertEq(v, p.version[1]);
    }

    /// The built views: the origin alone, class 0; the credit index names the entry.
    function _builtViews(Pay memory p, bytes32 ref) private view {
        IZetherTaxToken.TaxedEntry memory o;
        (o.fromUA, o.sendCounter) = (aId, 0);
        assertEq(abi.encode(_x().taxedEntry(ref)), abi.encode(o));
        assertEq(tok.transferEntry(ref).length + tok.transferMemo(ref).length, 0);
        for (uint256 i; i < _legs(p); ++i) {
            assertEq(tok.creditAt(p.to[i].ua, tok.accountState(p.to[i].ua).pendingSeq), ref);
        }
    }

    /// SAU-0003 on the taxed entry: `FULL` asks for the copies, `NONE` refuses them.
    function test_modes() public {
        aMode = uint8(ZetherTypes.AuditorMode.FULL);
        _use(_taxCfg(), "full");
        Pay memory p = _pay(1000, 100);
        audOut = true;
        (IZetherTaxToken.ZetherTaxPay memory t, IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs memory a) = _both(p);
        _no(t, a, "", abi.encodeWithSelector(IZetherToken.AuditorRequired.selector));
        audOut = false;
        (t, a) = _both(p);
        _send(t, a, _proof2(t, a, p, BAL, 0));
        IFactoryToken.TokenConfig memory c = _regCfg(false, uint256(1) << 40);
        IFactoryToken.TokenConfig memory x = _taxCfg();
        (c.grantDelay, c.features, c.reg) = (0, x.features & ~(uint256(1) << 32), x.reg);
        _use(c, "none");
        audForce = true;
        (t, a) = _both(p);
        _no(t, a, "", abi.encodeWithSelector(IZetherToken.AuditorForbidden.selector));
        audForce = false;
        (t, a) = _both(p);
        _send(t, a, _proof2(t, a, p, BAL, 0));
    }

    // ------------------------------------------------------------------ who C may not be, its key (rows 5, 6)

    function test_cIsAParty_refused() public {
        _floors(0, 5);
        Pay memory p = _payFee(1000, 100, 5);
        (IZetherTaxToken.ZetherTaxPay memory t, IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs memory a) = _both(p);
        bytes32[5] memory who = [aId, bId, tId, dId, audUA];
        for (uint256 i; i < 5; ++i) {
            a.secondAuditorUA = who[i];
            _no(t, a, "", abi.encodeWithSelector(IZetherSecondAuditor.SecondAuditorAsParty.selector, who[i]));
        }
        a.secondAuditorUA = 0;
        _no(t, a, "", abi.encodeWithSelector(IZetherSecondAuditor.SecondAuditorRequired.selector));
        a.secondAuditorUA = _uaOfKey(X_L);
        _no(t, a, "", abi.encodeWithSelector(IZetherSecondAuditor.SecondAuditorKeyMissing.selector, _uaOfKey(X_L)));
        a.secondAuditorUA = cId2;
        _send(t, a, _proof2(t, a, p, BAL, 0));
    }

    /// The verifier leaves this refusal to the token: the state's auditor key is a party's (payee, tax account, fee payee, payer), its
    /// copies there and left out, in the entry and in the statement's view; under another auditor key the payment lands.
    function test_stateAuditorAsParty_refused() public {
        _floors(0, 5);
        Pay memory p = _payFee(1000, 100, 5);
        uint256[4] memory xs = [bob.x, taxU.x, dave.x, alice.x];
        bytes memory err = abi.encodeWithSelector(IZetherToken.AuditorKeyAsParty.selector);
        IZetherTaxToken.ZetherTaxPay memory t;
        IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs memory a;
        uint256 snap = vm.snapshotState();
        for (uint256 i; i < 8; ++i) {
            audOut = i > 3;
            _auditorIs(xs[i % 4], 1);
            (t, a) = _both(p);
            _no(t, a, "", err);
            vm.expectRevert(err);
            _s().taxSecondAuditorStatement(t, a, 0);
            vm.revertToState(snap);
        }
        for (uint256 i; i < 2; ++i) {
            audOut = i == 1;
            _auditorIs(0xB0D1E5, 1); // control
            (t, a) = _both(p);
            _send(t, a, _proof2(t, a, p, BAL, 0));
            vm.revertToState(snap);
        }
    }

    /// The shared auditor as C without its copies, a listed one beside it, C frozen: each lands, and no audit word names C. Last a
    /// listed auditor as the token's: the word names it.
    function test_auditorOrFrozenAsC_lands() public {
        Pay memory p = _pay(1000, 100);
        (bytes memory key, bytes memory pop, bytes32 w) = (ZetherKeys.pub(X_L, bls), _listPop(tok, X_L), _word());
        vm.prank(audHolder);
        tok.enrolAuditorKey(key, pop, w);
        for (uint256 i; i < 4; ++i) {
            uint256 snap = vm.snapshotState();
            audOut = i == 0;
            if (i == 3) _nameAuditor(X_L, 0);
            (IZetherTaxToken.ZetherTaxPay memory t, IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs memory a) =
                i == 0 ? _both(p, audUA, ZetherKeys.pub(X_AUD, bls)) : i == 1 ? _both(p, _uaOfKey(X_L), key) : _both(p);
            if (i == 2) _freeze(cId2);
            bytes32 ref = _send(t, a, _proof2(t, a, p, BAL, 0));
            assertEq(tok.entryAuditorUA(ref), i == 3 ? _uaOfKey(X_L) : bytes32(0));
            assertEq(IZetherSecondAuditor(address(tok)).secondAuditorOf(ref).secondAuditorUA, a.secondAuditorUA);
            vm.revertToState(snap);
        }
    }

    // ------------------------------------------------------------------ the twin's refusals (rows 21, 23)

    function test_twinHooks() public {
        _floors(0, 5);
        Pay memory p = _payFee(1000, 100, 5);
        p.ben = cId;
        (IZetherTaxToken.ZetherTaxPay memory t, IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs memory a) = _both(p);
        bytes memory proof = _proof2(t, a, p, BAL, 0);
        uint256 snap = vm.snapshotState();
        _freeze(aId);
        _no(t, a, proof, abi.encodeWithSelector(IRegulatedToken.Frozen.selector, aId));
        vm.revertToState(snap);
        bytes32[3] memory seats = [cId, tId, dId]; // the beneficiary, the tax account, the hidden fee's payee
        for (uint256 i; i < 3; ++i) {
            _freeze(seats[i]);
            _no(t, a, proof, abi.encodeWithSelector(IRegulatedToken.FeeRecipientFrozen.selector, seats[i]));
            vm.revertToState(snap);
        }
        uint64 until = _pause();
        _no(t, a, proof, abi.encodeWithSelector(IRegulatedToken.TokenPaused.selector, until));
        vm.revertToState(snap);
        bytes32 w = _word();
        vm.prank(ownerA);
        IGovernance(address(tok)).disableFeature(TAX, w);
        _no(t, a, proof, abi.encodeWithSelector(IGovernance.FeatureNotSet.selector, TAX));
        vm.revertToState(snap);
        _retire(1);
        _no(t, a, proof, abi.encodeWithSelector(IConfidentialTax.ConfTaxNotConfigured.selector));
        vm.revertToState(snap);
        _class(1, 1, 90_000, 0, false, 0); // other words in force
        _no(t, a, proof, abi.encodeWithSelector(IConfidentialTax.TaxTermsMismatch.selector));
        vm.revertToState(snap);
        _freeze(bId); // the payee takes a shielded credit: not read, as the twin
        _send(t, a, proof);
    }

    function test_fields_refused() public {
        audOut = true;
        Pay memory p = _pay(1000, 100);
        (IZetherTaxToken.ZetherTaxPay memory t, IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs memory a) = _both(p);
        a.auditorCheck = 1;
        _no(t, a, "", abi.encodeWithSelector(IZetherToken.AuditorForbidden.selector));
        (a.auditorCheck, a.auditorUA) = (0, audUA);
        _no(t, a, "", abi.encodeWithSelector(IZetherToken.AuditorForbidden.selector));
        a.auditorUA = 0;
        t.sealedMemo = new bytes(80);
        _no(t, a, "", abi.encodeWithSelector(IZetherToken.BadPayload.selector, 80));
        t.sealedMemo = new bytes(81);
        t.kemVersionPayee = 1;
        _no(t, a, "", abi.encodeWithSelector(IZetherToken.BadPayload.selector, 0));
        t.kemVersionPayee = 0;
        uint256 deadline = t.validUntilBlock;
        t.validUntilBlock = 1 << 64;
        _no(
            t, a, "", abi.encodeWithSelector(IZetherToken.AmountOutOfRange.selector, uint256(1) << 64, uint256(1) << 64)
        );
        t.validUntilBlock = deadline;
        assertEq(deadline, (1 << 64) - 1, "control: the last block below the bound passes");
        _no(t, a, "", REJECTED);
    }

    /// ABS-0001, direct and signed, as the transfer's `test_auditorChoice_refused`.
    function test_auditorChoice_refused() public {
        _public(tok, payer, 100);
        (bytes memory key, bytes memory pop, bytes32 w) = (ZetherKeys.pub(X_L, bls), _listPop(tok, X_L), _word());
        vm.prank(audHolder);
        tok.enrolAuditorKey(key, pop, w);
        bytes32 off;
        (off, w) = (_uaOfKey(X_L), _word());
        vm.prank(audHolder);
        tok.disableAuditor(off, w);
        for (uint256 i; i < 2; ++i) {
            audOut = i == 1;
            if (audOut) _choice(audUA, abi.encodeWithSelector(IZetherToken.AuditorForbidden.selector));
            else _choice(0, abi.encodeWithSelector(IConfidentialToken.AuditorNotListed.selector, bytes32(0)));
            for (uint256 x = X_L; x < X_L + 2; ++x) {
                // taken off the list, never on it
                _choice(_uaOfKey(x), abi.encodeWithSelector(IConfidentialToken.AuditorNotListed.selector, _uaOfKey(x)));
            }
        }
    }

    function _choice(bytes32 named, bytes memory err) private {
        MetaTxLib.UAEnvelope memory e = _nEnv(0, 3);
        Pay memory p = _pay(1000, 100);
        (IZetherTaxToken.ZetherTaxPay memory t, IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs memory a) = _both(p);
        bytes32 own = a.auditorUA;
        bytes memory proof = _proof2(t, a, p, BAL, 0);
        a.auditorUA = named;
        _no(t, a, proof, err);
        a.auditorUA = own;
        proof = _proof2(t, a, p, BAL, _uaBindingOf(tok, e));
        a.auditorUA = named;
        IUARegistry.UASig memory s = _eoa(_digest2(e, t, a, proof));
        vm.expectRevert(err);
        ITaxSecondSigned(address(tok)).mtxConfidentialPayWithTaxSecondAuditor(e, t, a, proof, s);
        a.auditorUA = own;
        s = _eoa(_digest2(e, t, a, proof));
        uint256 snap = vm.snapshotState();
        ITaxSecondSigned(address(tok)).mtxConfidentialPayWithTaxSecondAuditor(e, t, a, proof, s);
        vm.revertToState(snap);
    }

    // ------------------------------------------------------------------ what the proof binds (rows 2, 3, 7, 17)

    function test_direct_changedField_refused() public {
        ZetherTypes.UA other = _user(0xC4A, address(0xC5)).ua;
        (bytes memory key, bytes memory pop, bytes32 w) = (ZetherKeys.pub(X_L, bls), _listPop(tok, X_L), _word());
        vm.prank(audHolder);
        tok.enrolAuditorKey(key, pop, w);
        Pay memory p = _pay(1000, 100);
        (IZetherTaxToken.ZetherTaxPay memory t, IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs memory a) = _both(p);
        bytes memory proof = _proof2(t, a, p, BAL, 0);
        a.secondAuditorUA = ZetherTypes.UA.unwrap(other);
        _no(t, a, proof, REJECTED);
        (a.secondAuditorUA, a.auditorUA) = (cId2, _uaOfKey(X_L));
        _no(t, a, proof, REJECTED);
        (a.auditorUA, a.auditorCheck) = (audUA, 1);
        _no(t, a, proof, REJECTED);
        a.auditorCheck = 0;
        t.payId = INVOICE;
        _no(t, a, proof, REJECTED);
        t.payId = 0;
        IZetherToken.G1 memory c = a.cAud2;
        a.cAud2 = t.tax.cAud;
        _no(t, a, proof, REJECTED);
        a.cAud2 = c;
        _send(t, a, proof);
    }

    /// Another amount for C, and without the token's auditor's copies another randomness beside its copy.
    function test_wrongCopy_refused() public {
        audOut = true;
        Pay memory p = _pay(1000, 100);
        (IZetherTaxToken.ZetherTaxPay memory t, IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs memory a) = _both(p);
        IZetherToken.G1 memory c = a.cAud2;
        (bytes memory wrong,) = prover.audCopy(ver, chloe.y, 1001, _tAud(_sOf(p), 0));
        a.cAud2 = _zPoint(wrong, 0);
        _no(t, a, _proof2(t, a, p, BAL, 0), REJECTED);
        a.cAud2 = c;
        IZetherToken.G1 memory d = t.net.dAud;
        t.net.dAud = _zPoint(ver.g1MulBase(77), 0);
        _no(t, a, _proof2(t, a, p, BAL, 0), REJECTED);
        t.net.dAud = d;
        _send(t, a, _proof2(t, a, p, BAL, 0));
    }

    function test_builtProof_refusedBothWays() public {
        Pay memory p = _pay(1000, 100);
        (IZetherTaxToken.ZetherTaxPay memory t, IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs memory a) = _both(p);
        bytes memory own = _proof2(t, a, p, BAL, 0);
        bytes memory built = _proof(t, p, BAL, 0);
        _no(t, a, built, REJECTED);
        _refused(t, own, REJECTED);
        uint256 snap = vm.snapshotState();
        _send(t, a, own);
        vm.revertToState(snap);
        _x().mtxConfidentialPayWithTax(t, _namedAud(t), audCheck, built);
    }

    // ------------------------------------------------------------------ relayed

    function test_signedEntry_andItsFields() public {
        _public(tok, payer, 100);
        MetaTxLib.UAEnvelope memory e = _nEnv(0, 3);
        e.feeRecipient = address(0x2222); // unbound: no digest reads it
        Pay memory p = _pay(1000, 100);
        (IZetherTaxToken.ZetherTaxPay memory t, IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs memory a) = _both(p);
        bytes memory proof = _proof2(t, a, p, BAL, _uaBindingOf(tok, e));
        IUARegistry.UASig memory s = _eoa(_digest2(e, t, a, proof));
        for (uint256 i; i < 3; ++i) {
            (a.auditorUA, a.auditorCheck, a.secondAuditorUA) =
            (i == 0 ? bytes32(0) : audUA, i == 1 ? 1 : 0, i == 2 ? audUA : cId2);
            vm.expectRevert(IMetaTx.MetaTxBadSignature.selector);
            ITaxSecondSigned(address(tok)).mtxConfidentialPayWithTaxSecondAuditor(e, t, a, proof, s);
        }
        a.secondAuditorUA = cId2;
        _no(t, a, proof, REJECTED); // out of its envelope
        ITaxSecondSigned(address(tok)).mtxConfidentialPayWithTaxSecondAuditor(e, t, a, proof, s);
        _hold(BAL - 1100, 1000, 100, 0);
        assertEq(tok.balanceOf(address(0x2222)), 3);
    }

    function _digest2(
        MetaTxLib.UAEnvelope memory e,
        IZetherTaxToken.ZetherTaxPay memory t,
        IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs memory a,
        bytes memory proof
    ) private view returns (bytes32) {
        string memory m = string.concat(
            string.concat('"args":', taxPayJson(t), ',"auditorUA":', h(a.auditorUA)),
            string.concat(',"auditorCheck":', num(a.auditorCheck), ',"secondAuditorUA":', h(a.secondAuditorUA)),
            string.concat(',"proof":"', vm.toString(proof), '"')
        );
        return typedDigest(
            address(tok),
            "UAZetherPayWithTaxSecondAuditor",
            '{"name":"from","type":"bytes32"},{"name":"args","type":"ZetherTaxPay"},{"name":"auditorUA","type":"bytes32"},{"name":"auditorCheck","type":"uint8"},{"name":"secondAuditorUA","type":"bytes32"},{"name":"proof","type":"bytes"}',
            string.concat(",", T_G1, ",", T_LEG, ",", T_TAX_PAY),
            _msg(e.from, m, e)
        );
    }

    /// Through the generic entry and never in a batch, as the twin.
    function test_generic_andNoBatch() public {
        MetaTxLib.UAEnvelope memory e = _nEnv(0, 0);
        Pay memory p = _pay(1000, 100);
        (IZetherTaxToken.ZetherTaxPay memory t, IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs memory a) = _both(p);
        MetaTxLib.UAMetaTransaction[] memory m = new MetaTxLib.UAMetaTransaction[](1);
        m[0] = MetaTxLib.UAMetaTransaction(
            e.from, "", e.batch, e.nonce, e.validUntil, e.mode, e.relayer, e.fee, e.feeRecipient
        );
        m[0].data = abi.encodeCall(
            IZetherSecondAuditorTax.mtxConfidentialPayWithTaxSecondAuditor,
            (t, a, _proof2(t, a, p, BAL, _uaBindingOf(tok, e)))
        );
        IUARegistry.UASig[] memory s = new IUARegistry.UASig[](1);
        s[0] = _eoa(tok.mtxDigest(m[0]));
        bytes4 sel = IZetherSecondAuditorTax.mtxConfidentialPayWithTaxSecondAuditor.selector;
        vm.expectRevert(abi.encodeWithSelector(IMetaTx.MtxNotBatchable.selector, sel));
        tok.mtxBatch(m, s);
        tok.mtxExecute(m[0], s[0]);
        _hold(BAL - 1100, 1000, 100, 0);
    }

    // ------------------------------------------------------------------ gas (row 30)

    /// The twin's dearest form (`ZetherTaxGas.t.sol`: the tax within bounds, a hidden fee above a rate, both envelopes, signed by
    /// an EOA with an outer fee) with C: regular and state gas apart, each within the reference limits of SAU-0060.
    /// forge-config: default.isolate = true
    function test_gas_dearestForm() public {
        _public(tok, payer, 100);
        _kemRecords();
        _class(1, 2, 80_000, 120_000, true, 0);
        _floors(5000, 0);
        Pay memory p = _payFee(1000, 100, 5);
        (p.payId, p.env[0], p.version[0]) = (INVOICE, _env1680(1), 3);
        (p.env[1], p.version[1]) = (_env1680(2), 4);
        MetaTxLib.UAEnvelope memory e = _nEnv(0, 3);
        (IZetherTaxToken.ZetherTaxPay memory t, IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs memory a) = _both(p);
        bytes memory proof = _proof2(t, a, p, BAL, _uaBindingOf(tok, e));
        bytes memory d = abi.encodeCall(
            ITaxSecondSigned.mtxConfidentialPayWithTaxSecondAuditor, (e, t, a, proof, _eoa(_digest2(e, t, a, proof)))
        );
        vm.prank(relayer);
        (bool ok,) = address(tok).call(d);
        assertTrue(ok, "lands");
        Vm.Gas memory g = vm.lastCallGas();
        emit log_named_uint("mtxConfidentialPayWithTaxSecondAuditor, dearest: calldata bytes", d.length);
        emit log_named_uint("  regular gas", g.gasTotalUsed);
        emit log_named_int("  state gas", g.gasStateUsed);
        assertLe(g.gasTotalUsed, 1 << 24, "a transaction's regular gas");
        assertLe(int256(uint256(g.gasTotalUsed)) + g.gasStateUsed, 60_000_000, "the reference block");
    }

    // ------------------------------------------------------------------ disclosure (SAU-0050)

    /// C opens the payee's leg of a taxed payment; the tax and the fee legs hold no copy of its. The other kinds as built.
    function test_disclosure_taxed() public {
        _floors(0, 5);
        Pay memory p = _payFee(1000, 100, 5);
        (IZetherTaxToken.ZetherTaxPay memory t, IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs memory a) = _both(p);
        bytes32 ref = _send(t, a, _proof2(t, a, p, BAL, 0));
        ITransferDisclosure.OpeningKind k = ITransferDisclosure.OpeningKind.SECOND_AUDITOR;
        bytes memory d = abi.encode(t.net.dAud);
        (bytes memory a1, bytes memory a2, uint256 z) =
            abi.decode(_cpOpening(tok, X_C, ref, 0, 1000, k, d), (bytes, bytes, uint256));
        bytes memory o = abi.encode(chloe.y, a1, a2, z);
        assertTrue(_vta(tok, ref, 0, 1000, k, o));
        assertFalse(_vta(tok, ref, 0, 1001, k, o));
        for (uint8 j = 1; j < 3; ++j) {
            vm.expectRevert(abi.encodeWithSelector(ITransferDisclosure.NoSecondAuditorCopy.selector, j));
            dis.verifyTransferAmount(address(tok), ref, j, 1000, k, o);
        }
        vm.expectRevert(abi.encodeWithSelector(ITransferDisclosure.BadRecipientIndex.selector, 3));
        dis.verifyTransferAmount(address(tok), ref, 3, 1000, k, o);
        bytes memory dOut = abi.encode(t.dOut);
        _payeeOpens(ref, 0, p.to[0], 1000, dOut);
        _payeeOpens(ref, 1, p.to[1], 100, dOut);
        _payeeOpens(ref, 2, p.to[2], 5, dOut);
        _auditorOpens(ref, d);
    }

    function _auditorOpens(bytes32 ref, bytes memory d) private view {
        ITransferDisclosure.OpeningKind k = ITransferDisclosure.OpeningKind.AUDITOR;
        assertTrue(_vta(tok, ref, 0, 1000, k, _cpOpening(tok, X_AUD, ref, 0, 1000, k, d)));
    }

    function _payeeOpens(bytes32 ref, uint256 j, User memory u, uint256 v, bytes memory dOut) private view {
        ITransferDisclosure.OpeningKind k = ITransferDisclosure.OpeningKind.RECEIVER_X;
        assertTrue(_vta(tok, ref, j, v, k, _cpOpening(tok, u.x, ref, j, v, k, dOut)), "each payee its own leg");
        (bytes memory ct, bytes memory y) = dis.transferCiphertext(address(tok), ref, j);
        assertEq(ct.length, j == 0 ? 640 : 512);
        assertEq(y, u.y);
    }

    // ------------------------------------------------------------------ the transfer with C on a regulated token

    /// Every hook of the twin at the transfer: the payer frozen, the beneficiary frozen, the token paused; a frozen payee and a
    /// frozen C land. (The token itself as beneficiary: `ZetherTax.t.sol`.)
    function test_transfer_regulatedHooks() public {
        User[] memory to = new User[](1);
        to[0] = bob;
        uint256[] memory v = new uint256[](1);
        v[0] = 10;
        uint256 s = 0x5E1;
        IZetherToken.ZetherMulti memory t =
            _zMulti(_multiPayload(tok, alice, to, v, s, tok.accountState(alice.ua)), ZetherTypes.UA.wrap(cId));
        IZetherSecondAuditor.ZetherSecondAuditorArgs memory a;
        (bytes memory c,) = prover.audCopy(ver, chloe.y, 10, _tAud(s, 0));
        (a.cAud2, a.auditorUA, a.secondAuditorUA) = (new IZetherToken.G1[](1), _namedAud(t), cId2);
        (a.cAud2[0], a.recordMode) = (_zPoint(c, 0), dMode == 0 ? 1 : 0);
        IZetherSecondAuditor x = IZetherSecondAuditor(address(tok));
        bytes memory proof = prover2.proveTransferMulti(
            ver, x.transferSecondAuditorStatement(t, a, 0), _multiWitness(alice.x, s, v, BAL - FEE)
        );
        uint256 snap = vm.snapshotState();
        _freeze(aId);
        vm.expectRevert(abi.encodeWithSelector(IRegulatedToken.Frozen.selector, aId));
        x.mtxConfidentialTransferSecondAuditor(t, a, proof);
        vm.revertToState(snap);
        _freeze(cId);
        vm.expectRevert(abi.encodeWithSelector(IRegulatedToken.FeeRecipientFrozen.selector, cId));
        x.mtxConfidentialTransferSecondAuditor(t, a, proof);
        vm.revertToState(snap);
        uint64 until = _pause();
        vm.expectRevert(abi.encodeWithSelector(IRegulatedToken.TokenPaused.selector, until));
        x.mtxConfidentialTransferSecondAuditor(t, a, proof);
        vm.revertToState(snap);
        _freeze(bId);
        _freeze(cId2);
        x.mtxConfidentialTransferSecondAuditor(t, a, proof);
        assertTrue(_holds(tok, bob, 10, false));
        assertEq(tok.balanceOfUA(cId), FEE * SCALE, "the public fee");
    }
}

contract ZetherSecondAuditorTaxedKind10Test is ZetherSecondAuditorTaxedBase {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }
}

contract ZetherSecondAuditorTaxedKind11Test is ZetherSecondAuditorTaxedBase {
    function _isWrapped() internal pure override returns (bool) {
        return true;
    }
}
