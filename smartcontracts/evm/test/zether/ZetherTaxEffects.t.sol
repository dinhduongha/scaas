// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {ZetherTaxFixture} from "./helpers/ZetherTaxFixture.sol";
import {ZetherKeys} from "./helpers/ZetherKeys.sol";
import {NormalZetherToken} from "../../src/zether/NormalZetherToken.sol";
import {IConfidentialTax} from "../../src/regulated/IRegulatedToken.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {TaxLanding} from "../as/helpers/TaxLanding.sol";
import {ZetherTypes} from "../../src/zether/ZetherTypes.sol";
import {IZetherToken} from "../../src/zether/IZetherToken.sol";
import {IZetherTaxToken} from "../../src/zether/IZetherTaxToken.sol";
import {ZetherTaxLib} from "../../src/zether/ZetherTaxLib.sol";
import {ITransferDisclosure} from "../../src/zether/ITransferDisclosure.sol";
import {Vm} from "forge-std/Vm.sol";

/// Rolls an account over and then calls the direct entry, in one transaction; keeps the account as the entry read it.
contract RollThenPay {
    IZetherToken.AccountState internal _before;

    function run(NormalZetherToken t, bytes32 ua, uint64 expected, bytes calldata pay) external {
        t.mtxRollOver(ua, expected);
        _before = t.accountState(ZetherTypes.UA.wrap(ua));
        (bool ok,) = address(t).call(pay);
        require(ok, "pay");
    }

    function read() external view returns (IZetherToken.AccountState memory) {
        return _before;
    }
}

/// What a landed taxed payment leaves in state, its readers and its events (ZTX-0023, ZTX-0024). The readers through the
/// production prover are in `ZetherProverCross.t.sol`.
abstract contract ZetherTaxEffectsBase is ZetherTaxFixture, TaxLanding {
    /// The stored record is the one the multi-recipient entry stores for the same legs, `s` and salt; each leg is addressed
    /// and disclosed as a leg of it.
    function test_record_isMultiRecord() public {
        _floors(0, 5);
        for (uint256 m = 2; m < 4; ++m) {
            uint256 snap = vm.snapshotState();
            Pay memory p = m == 3 ? _payFee(1000, 100, 5) : _pay(1000, 100);
            User[] memory to = new User[](m);
            for (uint256 j; j < m; ++j) {
                to[j] = p.to[j];
            }
            Tx memory x = _proveMulti(tok, alice, to, _vals(p), BAL, _none(), ZetherTypes.TransferMode.HASH);
            bytes32 ref = tok.mtxConfidentialTransferCompact(
                _zMulti(x.payload, _none()), _namedAud(_zMulti(x.payload, _none())), 0, x.proof
            );
            bytes memory r = tok.transferEntry(ref);
            assertEq(r.length, 16 + 640 * m);
            vm.revertToState(snap);
            sFix = x.s;
            (bytes32 got,,) = _land(p, BAL);
            assertEq(got, ref, "the entryRef");
            assertEq(tok.transferEntry(ref), r, "the record");
            _disclosures(ref, p, x.s);
            vm.revertToState(snap);
        }
    }

    function _disclosures(bytes32 ref, Pay memory p, uint256 s) internal view {
        uint256[] memory v = _vals(p);
        for (uint256 j; j < v.length; ++j) {
            (bytes memory ct, bytes memory yTo) = dis.transferCiphertext(address(tok), ref, j);
            assertEq(yTo, p.to[j].y, "the leg's key");
            ITransferDisclosure.OpeningKind k = ITransferDisclosure.OpeningKind.SENDER_S;
            assertTrue(_vta(tok, ref, j, v[j], k, abi.encode(s)), "SENDER_S");
            assertFalse(_vta(tok, ref, j, v[j] + 1, k, abi.encode(s)), "another amount");
            _cp(ref, j, v[j], ITransferDisclosure.OpeningKind.SENDER_CP, s, yTo);
            _cp(ref, j, v[j], ITransferDisclosure.OpeningKind.RECEIVER_X, p.to[j].x, _slice(ct, 128, 128));
            _cp(ref, j, v[j], ITransferDisclosure.OpeningKind.AUDITOR, X_AUD, _slice(ct, 384, 128));
        }
    }

    function _slice(bytes memory b, uint256 at, uint256 n) internal pure returns (bytes memory o) {
        o = new bytes(n);
        for (uint256 i; i < n; ++i) {
            o[i] = b[at + i];
        }
    }

    function _cp(bytes32 ref, uint256 j, uint256 v, ITransferDisclosure.OpeningKind k, uint256 x, bytes memory base)
        private
        view
    {
        assertTrue(_vta(tok, ref, j, v, k, _cpOpening(tok, x, ref, j, v, k, base)), "an opening");
        assertFalse(_vta(tok, ref, j, v + 1, k, _cpOpening(tok, x, ref, j, v, k, base)), "another amount");
    }

    function _entryIs(bytes32 ref, uint64 counter, uint8 class, bool fee, bool aud, bytes32 payId) internal view {
        IZetherTaxToken.TaxedEntry memory e = _x().taxedEntry(ref);
        assertEq(e.fromUA, aId, "the buyer");
        assertEq(e.sendCounter, counter, "the counter before the payment");
        assertEq(_ref(tok, alice, e.sendCounter), ref, "they hash to the entryRef");
        assertEq(e.taxClass, class, "the class");
        assertEq(e.feeLeg, fee, "the fee leg");
        assertEq(e.auditorOn, aud, "the auditor's copies");
        assertEq(e.payId, payId, "payId");
    }

    function test_taxedEntry_record() public {
        _floors(0, 5);
        _class(2, 1, 50_000, 0, false, 0);
        (bytes32 r0,,) = _land(_pay(100, 10), BAL);
        Pay memory p = _payFee(100, 5, 5);
        (p.class, p.payId) = (2, keccak256("invoice"));
        audOut = true;
        (bytes32 r1,,) = _land(p, BAL - 110);
        audOut = false;
        _entryIs(r0, 0, 1, false, true, 0);
        _entryIs(r1, 1, 2, true, false, p.payId);
        User[] memory to = new User[](1);
        to[0] = bob;
        uint256[] memory v = new uint256[](1);
        v[0] = 10;
        Tx memory x = _proveMulti(tok, alice, to, v, BAL - 220, _none(), ZetherTypes.TransferMode.HASH);
        bytes32 r2 = tok.mtxConfidentialTransferCompact(
            _zMulti(x.payload, _none()), _namedAud(_zMulti(x.payload, _none())), 0, x.proof
        );
        assertGt(tok.transferEntry(r2).length, 0, "control: it landed");
        IZetherTaxToken.TaxedEntry memory want;
        (want.fromUA, want.sendCounter) = (aId, 2);
        assertEq(abi.encode(_x().taxedEntry(r2)), abi.encode(want), "a plain transfer: its origin alone");
    }

    function _envelopeIs(bytes32 ref, uint8 role, bytes memory want, uint64 version) internal view {
        (bytes memory e, uint64 v) = _x().payEnvelope(ref, role);
        assertEq(e, want, "the envelope");
        assertEq(v, version, "its KEM version");
    }

    /// One envelope of either role is stored in equal lengths: the record's flags tell which it is.
    function test_envelopes_toldByFlags() public {
        _kemRecords();
        bytes32[3] memory ref;
        uint256 bal = BAL;
        for (uint256 i; i < 3; ++i) {
            Pay memory p = _pay(100, 10);
            p.payId = keccak256("invoice");
            if (i != 1) (p.env[0], p.version[0]) = (_env1680(1), 3);
            if (i != 0) (p.env[1], p.version[1]) = (_env1680(2), 4);
            (ref[i],,) = _land(p, bal);
            bal -= 110;
        }
        IZetherTaxToken.TaxedEntry memory a = _x().taxedEntry(ref[0]);
        IZetherTaxToken.TaxedEntry memory b = _x().taxedEntry(ref[1]);
        assertEq(a.envelopeData.code.length, 1 + 1688);
        assertEq(b.envelopeData.code.length, 1 + 1688, "equal lengths");
        assertTrue(a.envelopePayee && !a.envelopeTax && !b.envelopePayee && b.envelopeTax, "the flags");
        _envelopeIs(ref[0], 0, _env1680(1), 3);
        _envelopeIs(ref[0], 1, "", 0);
        _envelopeIs(ref[1], 0, "", 0);
        _envelopeIs(ref[1], 1, _env1680(2), 4);
        _envelopeIs(ref[2], 0, _env1680(1), 3);
        _envelopeIs(ref[2], 1, _env1680(2), 4);
        _envelopeIs(ref[2], 2, "", 0); // no such role
    }

    function _landingToken() internal view override returns (address, address) {
        return (address(tok), address(factory));
    }

    function _landingWords(Words w, bool retire) internal override {
        uint32 d = uint32(w);
        if (retire) return _retire(1);
        _class(1, 1, [uint32(100_000), 90_000, 110_000][d], 0, false, 0);
        _minAmt([uint64(3), 2, 4][d]);
        _floors(0, [uint64(5), 4, 6][d]);
    }

    function _landTaxed(uint256 i, bool feeLeg) internal override returns (bytes32 ref, bytes memory words) {
        IZetherTaxToken.ZetherTaxPay memory t;
        (ref, t,) = _land(feeLeg ? _payFee(100, 10, 5) : _pay(100, 10), BAL - 115 * i);
        words = abi.encode(t.taxRateLo, t.taxFloor, t.taxRateHi, t.taxCap, t.minAmt, t.feeRateLo, t.feeFloor);
    }

    function _landingOf(bytes32 ref) internal view override returns (uint16[3] memory) {
        IZetherTaxToken.TaxedEntry memory e = _x().taxedEntry(ref);
        return [e.termsVersion, e.minAmtVersion, e.feeFloorsVersion];
    }

    /// PFS-0017: the fee word of the statement, direct and relayed, with a beneficiary and without one.
    function test_taxedEntry_publicFee() public {
        for (uint256 i; i < 4; ++i) {
            uint256 snap = vm.snapshotState();
            Pay memory p = _pay(100, 10);
            if (i & 1 != 0) p.ben = cId;
            bytes32 ref = _ref(tok, alice, 0);
            if (i < 2) {
                _land(p, BAL);
            } else {
                MetaTxLib.UAEnvelope memory e = _envOf(MetaTxLib.pad(payer), false);
                IZetherTaxToken.ZetherTaxPay memory t = _args(p);
                (bool ok,) = address(tok).call(_named(e, t, _proof(t, p, BAL, _uaBindingOf(tok, e))));
                assertTrue(ok, "relayed");
            }
            assertEq(_x().taxedEntry(ref).fee, i & 1 != 0 ? FEE : 0, "the statement's fee word");
            assertEq(tok.balanceOfUA(cId), i & 1 != 0 ? FEE * SCALE : 0, "control: what was paid");
            vm.revertToState(snap);
        }
    }

    /// Each leg at its own account's number: two shields to `bob` before the payment, one to the tax account, none to `dave`.
    function test_creditIndex_eachLeg() public {
        _floors(0, 5);
        _fund(tok, bob, 7);
        _fund(tok, bob, 7);
        _fund(tok, taxU, 7);
        (bytes32 ref,,) = _land(_payFee(1000, 100, 5), BAL);
        bytes32[3] memory ua = [bId, tId, dId];
        for (uint256 i; i < 3; ++i) {
            uint64 seq = tok.accountState(ZetherTypes.UA.wrap(ua[i])).pendingSeq;
            assertEq(seq, 3 - i, "control: credited, each at a number of its own");
            assertEq(tok.creditAt(ZetherTypes.UA.wrap(ua[i]), seq), ref, "the credit's payment");
            assertEq(tok.creditAt(ZetherTypes.UA.wrap(ua[i]), seq + 1), 0, "no later credit");
        }
        assertEq(tok.creditAt(bob.ua, 2), 0, "a shield's credit");
        User[] memory to = new User[](1);
        to[0] = bob;
        uint256[] memory v = new uint256[](1);
        v[0] = 10;
        Tx memory x = _proveMulti(tok, alice, to, v, BAL - 1105, _none(), ZetherTypes.TransferMode.HASH);
        bytes32 plain = tok.mtxConfidentialTransferCompact(
            _zMulti(x.payload, _none()), _namedAud(_zMulti(x.payload, _none())), 0, x.proof
        );
        assertEq(tok.accountState(bob.ua).pendingSeq, 4, "control: credited");
        assertEq(tok.creditAt(bob.ua, 4), plain, "a plain transfer's credit");
    }

    function test_supply_unchanged() public {
        _floors(0, 5);
        (uint256 shielded, uint256 supply, uint256 pool) =
            (tok.totalShielded(), tok.totalSupply(), tok.balanceOf(SHIELD_POOL_));
        _land(_payFee(1000, 100, 5), BAL);
        assertEq(tok.totalShielded(), shielded, "N, T and F stay shielded");
        assertEq(tok.balanceOf(SHIELD_POOL_), pool);
        Pay memory p = _pay(100, 10);
        p.ben = cId;
        _land(p, BAL - 1105);
        assertEq(tok.totalShielded(), shielded - FEE, "the public fee leaves");
        assertEq(tok.balanceOf(SHIELD_POOL_), pool - FEE * SCALE);
        assertEq(tok.balanceOfUA(cId), FEE * SCALE);
        assertEq(tok.totalSupply(), supply);
    }

    /// A payment with copies in auditor epoch 1 keeps that epoch's key, after a second rotation too.
    function test_auditorKey_ofTheLandingsEpoch() public {
        _auditorIs(0xB0D1E5, 1);
        (bytes32 ref,,) = _land(_pay(1000, 100), BAL);
        bytes memory key = ZetherKeys.pub(0xB0D1E5, bls);
        assertEq(tok.auditorKeyOf(ref), key, "the landing's key");
        _auditorIs(0xB0D1E6, 2);
        assertEq(tok.auditorKeyOf(ref), key, "after a rotation");
        assertEq(tok.auditorKey(), ZetherKeys.pub(0xB0D1E6, bls), "control: rotated");
    }

    // ------------------------------------------------------------------ a past statement (ZTX-0023)

    /// What a rebuild reads: the call's terms, the tax account, the auditor key and the sender's account.
    struct Past {
        IZetherTaxToken.ZetherTaxPay t;
        bytes32 taxAccount;
        bytes auditorKey;
        IZetherToken.AccountState a;
    }

    /// ZTX-0011's bytes of a direct payment with an auditor and a fee leg and no envelope, from `q` and the tax record.
    function _rebuild(bytes32 ref, Past memory q) internal view returns (bytes memory) {
        IZetherTaxToken.TaxedEntry memory e = _x().taxedEntry(ref);
        bytes memory b = abi.encode(
            keccak256("SCAAS-ZETHER-OP-TRANSFER-TAX-V1/HASH"),
            _x().proofSystemIdTax(),
            block.chainid,
            tok.chainUid(),
            address(tok),
            keccak256("ZTX_V1_DIRECT"),
            _tagged(ref, q.auditorKey),
            uint256(e.sendCounter)
        );
        b = bytes.concat(
            b,
            abi.encode(uint256(q.a.accSeq), q.t.beneficiaryUA == 0 ? 0 : tok.confidentialFee(), q.t.beneficiaryUA),
            abi.encode(uint256(0), bytes32(0), uint128(q.t.salt), keccak256(tok.transferMemo(ref))),
            abi.encode(q.t.validUntilBlock)
        );
        b = bytes.concat(
            b,
            abi.encode(_ua(q.t.net.yTo), q.taxAccount, _ua(q.t.relayFee.yTo)),
            abi.encode(q.t.taxRateLo, q.t.taxFloor, q.t.taxRateHi, q.t.taxCap, q.t.minAmt),
            abi.encode(q.t.feeRateLo, q.t.feeFloor, e.payId, bytes32(0), e.taxClass)
        );
        b = bytes.concat(b, abi.encode(q.t.yFrom), q.auditorKey, q.a.accC, q.a.accD, abi.encode(q.t.dOut, q.t.cDeb));
        return bytes.concat(b, abi.encode(q.t.net, q.t.tax, q.t.relayFee));
    }

    /// ABS-0011's binding of a direct payment with a copy: the auditor of the entry's key, the flag of its record.
    function _tagged(bytes32 ref, bytes memory key) internal view returns (bytes32) {
        (, uint8 check,) = tok.entryAuditorMeta(ref);
        return keccak256(
            abi.encode(keccak256("SCAAS-ZETHER-AUDITOR-V1"), ZetherTypes.UA.unwrap(ZetherTypes.toUA(key)), check)
        );
    }

    function _ua(IZetherToken.G1 memory y) internal pure returns (bytes32) {
        return ZetherTypes.UA.unwrap(ZetherTypes.toUA(abi.encode(y)));
    }

    /// The tax account of `ref` from its record: leg 1's key.
    function _paidAccount(bytes32 ref) internal view returns (bytes32) {
        return ZetherTypes.UA.unwrap(ZetherTypes.toUA(_slice(tok.transferEntry(ref), 16 + 640, 128)));
    }

    function _pastOf(bytes32 ref, IZetherTaxToken.ZetherTaxPay memory t, IZetherToken.AccountState memory a)
        internal
        view
        returns (Past memory)
    {
        return Past(t, _paidAccount(ref), tok.auditorKeyOf(ref), a);
    }

    function test_pastStatement_rebuilt_afterEverySetter() public {
        _floors(0, 5);
        Pay memory p = _payFee(1000, 100, 5);
        IZetherToken.AccountState memory a = tok.accountState(alice.ua);
        IZetherTaxToken.ZetherTaxPay memory t = _args(p);
        bytes memory st = _x().taxStatement(t, _namedAud(t), 0, 0);
        bytes memory proof = _proofOver(st, t, p, BAL);
        bytes32 ref = _x().mtxConfidentialPayWithTax(t, _namedAud(t), 0, proof);
        uint256 snap = vm.snapshotState();
        for (uint256 i; i < 6; ++i) {
            assertEq(_rebuild(ref, _pastOf(ref, t, a)), st, "control: before the change");
            Past memory now_ = _afterChange(i, ref, t, a);
            assertEq(_rebuild(ref, _pastOf(ref, t, a)), st, "the landing's sources");
            assertTrue(taxVer.verifyTransferTax(_rebuild(ref, _pastOf(ref, t, a)), proof), "the call's proof");
            assertTrue(keccak256(_rebuild(ref, now_)) != keccak256(st), "the source in force now gives other bytes");
            vm.revertToState(snap);
        }
    }

    /// Makes change `i`, then the rebuild's inputs with that one read as it is in force now.
    function _afterChange(
        uint256 i,
        bytes32 ref,
        IZetherTaxToken.ZetherTaxPay memory t,
        IZetherToken.AccountState memory a
    ) internal returns (Past memory q) {
        IZetherTaxToken.ZetherTaxPay memory u = abi.decode(abi.encode(t), (IZetherTaxToken.ZetherTaxPay));
        q = _pastOf(ref, u, a);
        if (i == 0) {
            _class(1, 1, 80_000, 0, false, 0);
            IConfidentialTax.TaxTerms memory w = _c().confTaxClass(1).terms;
            (u.taxRateLo, u.taxRateHi) = (w.taxRateLo, w.taxRateHi);
        } else if (i == 1) {
            _minAmt(7);
            (u.minAmt,,,) = _c().confMinAmt();
        } else if (i == 2) {
            _floors(0, 4);
            (u.feeRateLo, u.feeFloor,,,,) = _c().confFeeFloors();
        } else if (i == 3) {
            _map(bId, cId);
            q.taxAccount = _c().taxAccountOf(bId);
        } else if (i == 4) {
            _auditorIs(0xB0D1E5, 1);
            q.auditorKey = tok.auditorKey();
        } else {
            _land(_pay(100, 10), BAL - 1105);
            q.a = tok.accountState(alice.ua);
        }
    }

    /// The seventh case: the outer transaction rolls the sender over before the entry, so only the state just before the call
    /// gives the statement; alone in its transaction the payment rebuilds from either state.
    function test_pastStatement_rolledOverInTheSameTransaction() public {
        _floors(0, 5);
        _fund(tok, alice, 500);
        Pay memory p = _payFee(1000, 100, 5);
        RollThenPay outer = new RollThenPay();
        uint64 seq = tok.accountState(alice.ua).pendingSeq;
        IZetherToken.AccountState memory before = tok.accountState(alice.ua);
        uint256 snap = vm.snapshotState();
        tok.mtxRollOver(aId, seq);
        IZetherToken.AccountState memory rolled = tok.accountState(alice.ua);
        IZetherTaxToken.ZetherTaxPay memory t = _args(p);
        bytes memory st = _x().taxStatement(t, _namedAud(t), 0, 0);
        bytes memory proof = _proofOver(st, t, p, BAL + 500);
        bytes32 ref = _x().mtxConfidentialPayWithTax(t, _namedAud(t), 0, proof); // control: alone, the state before its transaction
        assertEq(_rebuild(ref, _pastOf(ref, t, rolled)), st);
        vm.revertToState(snap);
        outer.run(tok, aId, seq, abi.encodeCall(IZetherTaxToken.mtxConfidentialPayWithTax, (t, _namedAud(t), 0, proof)));
        assertEq(_rebuild(ref, _pastOf(ref, t, outer.read())), st, "the account just before the call");
        assertTrue(taxVer.verifyTransferTax(st, proof));
        assertTrue(keccak256(_rebuild(ref, _pastOf(ref, t, before))) != keccak256(st), "before the transaction");
    }

    // ------------------------------------------------------------------ the events (ZTX-0024)

    function test_events_noAmount() public {
        _land(_pay(100, 10), BAL); // the event's counter is not 0
        _floors(0, 5);
        Pay memory p = _payFee(1000, 100, 5);
        (p.ben, p.payId) = (cId, keccak256("invoice"));
        IZetherTaxToken.ZetherTaxPay memory t = _args(p);
        bytes memory proof = _proof(t, p, BAL - 110, 0);
        vm.recordLogs();
        bytes32 ref = _x().mtxConfidentialPayWithTax(t, _namedAud(t), 0, proof);
        Vm.Log[] memory l = vm.getRecordedLogs();
        uint256 seen;
        for (uint256 i; i < l.length; ++i) {
            if (l[i].topics[0] == IZetherTaxToken.ConfidentialPaymentTaxed.selector) {
                assertEq(l[i].topics.length, 4);
                assertEq(l[i].topics[1], ref);
                assertEq(l[i].topics[2], aId);
                assertEq(l[i].topics[3], bId);
                assertEq(l[i].data, abi.encode(tId, dId, cId, FEE, uint64(1), p.payId, uint8(1)), "the public fee only");
                seen |= 1;
            } else if (l[i].topics[0] == IZetherToken.TransferBundles.selector) {
                assertEq(l[i].data, abi.encode(tok.transferEntry(ref)), "R");
                seen |= 2;
            }
        }
        assertEq(seen, 3, "both events");
    }

    /// ZTX-0030: the entry has no gas, block or width condition: the dearest form lands under a limit that holds it.
    function test_noGasCondition_inEntry() public {
        _floors(5000, 0);
        _class(1, 2, 80_000, 120_000, true, 0);
        _kemRecords();
        Pay memory p = _payFee(1000, 100, 5);
        (p.ben, p.payId) = (cId, keccak256("invoice"));
        (p.env, p.version) = ([_env1680(1), _env1680(2)], [uint64(3), 4]);
        IZetherTaxToken.ZetherTaxPay memory t = _args(p);
        bytes memory proof = _proof(t, p, BAL, 0);
        string memory src = vm.readFile("src/zether/ZetherTaxLib.sol");
        assertFalse(vm.contains(src, "gasleft()") || vm.contains(src, "gaslimit"), "no reading of gas or of a limit");
        _x().mtxConfidentialPayWithTax{gas: 60_000_000}(t, _namedAud(t), 0, proof);
        _hold(BAL - 1105 - FEE, 1000, 100, 5);
    }

    /// The library runs on the token's storage and never on its own (ZTX-0025).
    function test_delegatecallContext() public {
        address lib = address(ZetherTaxLib);
        assertGt(lib.code.length, 0);
        IZetherTaxToken.ZetherTaxPay memory t = _args(_pay(1000, 100));
        bytes memory proof = _proof(t, _pay(1000, 100), BAL, 0);
        vm.record();
        _x().mtxConfidentialPayWithTax(t, _namedAud(t), 0, proof);
        (bytes32[] memory r, bytes32[] memory w) = vm.accesses(lib);
        assertEq(r.length + w.length, 0, "nothing of the library's own");
        (r, w) = vm.accesses(address(tok));
        assertGt(w.length, 0, "the token's storage");
    }
}

contract ZetherTaxEffectsKind10Test is ZetherTaxEffectsBase {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }
}

contract ZetherTaxEffectsKind11Test is ZetherTaxEffectsBase {
    function _isWrapped() internal pure override returns (bool) {
        return true;
    }
}
