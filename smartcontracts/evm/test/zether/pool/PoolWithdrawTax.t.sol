// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {ZetherKeys} from "../helpers/ZetherKeys.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {IAdmin} from "../../../src/governance/IAdmin.sol";
import {IGovernance} from "../../../src/governance/IGovernance.sol";
import {IRegulatedToken, IConfidentialTax} from "../../../src/regulated/IRegulatedToken.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../../src/ua/UAKinds.sol";
import {IZetherToken} from "../../../src/zether/IZetherToken.sol";
import {IZetherTaxToken} from "../../../src/zether/IZetherTaxToken.sol";
import {NormalZetherToken} from "../../../src/zether/NormalZetherToken.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {IZetherPool} from "../../../src/zether/pool/IZetherPool.sol";
import {IZetherPoolTax} from "../../../src/zether/pool/IZetherPoolTax.sol";
import {IZetherPoolVerifier} from "../../../src/zether/pool/IZetherPoolVerifier.sol";
import {ZetherPoolLib} from "../../../src/zether/pool/ZetherPoolLib.sol";
import {ZetherPoolStore} from "../../../src/zether/pool/ZetherPoolStore.sol";
import {ZetherPoolTaxLib} from "../../../src/zether/pool/ZetherPoolTaxLib.sol";
import {ZetherPoolTypes} from "../../../src/zether/pool/ZetherPoolTypes.sol";
import {TaxLanding} from "../../as/helpers/TaxLanding.sol";
import {PoolTaxEntryBase} from "./harness/PoolTaxEntryFixture.t.sol";

/// The library's own digest, over given words.
contract TaxDigestHarness {
    function digest(
        bytes32 separator,
        ZetherPoolTypes.ZetherPoolPayWithTax calldata p,
        ZetherPoolTaxLib.CtxHashes memory h
    ) external pure returns (bytes32) {
        return ZetherPoolTaxLib._digest(separator, p, h);
    }
}

/// @notice `mtxPoolPayWithTax` (spec 2026-12-22-zether-pool-taxed-payment.md ZPX-0002, 0003, 0006 to 0013; plan Tasks P6 to P8) on
///         tokens of kinds 10 and 11 with the rows of `tax-entries.json`: real proofs of the pool crate, each bound to its call.
///         UNAUDITED.
abstract contract PoolTaxTestBase is PoolTaxEntryBase, TaxLanding {
    uint256 internal constant R = ZetherPoolTypes.R;
    TaxDigestHarness internal dh;

    function setUp() public virtual {
        _taxScenario();
        dh = new TaxDigestHarness();
        _kemRecords();
    }

    // ------------------------------------------------------------------ the words of the landing (PFS-0011)

    function _landingToken() internal view override returns (address, address) {
        return (t10, address(factory));
    }

    function _landingWords(Words w, bool retire) internal override {
        uint32 d = uint32(w);
        if (retire) return _retire(t10, 1);
        _class(t10, 1, 1, [uint32(100_000), 90_000, 110_000][d], 0, false, 0);
        _minAmt(t10, [uint64(0), 0, 7][d]); // the rows' proofs are over 0
        _floors(t10, 0, [uint64(5), 4, 6][d]);
    }

    function _landTaxed(uint256 i, bool feeLeg) internal override returns (bytes32, bytes memory) {
        TCall memory c = this.load(_indexOf(!feeLeg ? "t1" : i == 0 ? "t1_c_both" : "as_plain"));
        _pay(c);
        ZetherPoolTypes.ZetherPoolPayWithTax memory p = c.p;
        return
            (p.nullifier, abi.encode(p.taxRateLo, p.taxFloor, p.taxRateHi, p.taxCap, p.minAmt, p.feeRateLo, p.feeFloor));
    }

    function _landingOf(bytes32 nf) internal view override returns (uint16[3] memory) {
        ZetherPoolTypes.ZetherPoolTaxRecord memory r = _tx(t10).poolTaxed(nf).tax;
        return [r.termsVersion, r.minAmtVersion, r.feeFloorsVersion];
    }

    function _sel(bytes4 s) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(s);
    }

    function _copyOf(TCall memory c) internal pure returns (TCall memory) {
        return abi.decode(abi.encode(c), (TCall));
    }

    function _pool(address t) internal pure returns (IZetherPool) {
        return IZetherPool(t);
    }

    function _tx(address t) internal pure returns (IZetherPoolTax) {
        return IZetherPoolTax(t);
    }

    function _pending(address t, User memory u) internal view returns (IZetherToken.AccountState memory) {
        return NormalZetherToken(t).accountState(u.ua);
    }

    /// Every record the entry writes, the parties' accounts and the supply.
    function _state(address t) internal view returns (bytes32) {
        bytes memory b = abi.encode(
            NormalZetherToken(t).totalShielded(),
            NormalZetherToken(t).balanceOf(MetaTxLib.SHIELD_POOL),
            NormalZetherToken(t).balanceOf(RELAYER),
            _pool(t).poolNextIndex(),
            _pool(t).poolDeliveryCount()
        );
        User[4] memory us = [bob, taxU, dave, alice];
        for (uint256 i; i < 4; ++i) {
            b = bytes.concat(b, abi.encode(_pending(t, us[i])));
        }
        (ZetherPoolTypes.ZetherPoolSpendRecord[] memory s, uint64 n) = _pool(t).poolSpends(0, 100);
        (ZetherPoolTypes.ZetherPoolTaxedSpend[] memory x,) = _tx(t).poolTaxedSpends(0, 100);
        return keccak256(bytes.concat(b, abi.encode(s, n, x)));
    }

    /// `c` is refused with `err`, nothing moved, its nullifier unspent.
    function _refused(TCall memory c, bytes memory err) internal {
        bytes32 s = _state(c.t);
        vm.prank(RELAYER);
        (bool ok, bytes memory ret) = c.t.call(_data(c));
        assertFalse(ok, "refused");
        assertEq(ret, err, "by its name");
        assertEq(_state(c.t), s, "nothing moved");
    }

    /// Refused before any proof is read: with no proof at all the named check answers (`_reaches` is its control).
    function _early(TCall memory c, bytes memory err) internal {
        TCall memory d = _copyOf(c);
        d.proof = "";
        _refused(d, err);
    }

    /// `c` passes every check before the proof.
    function _reaches(TCall memory c) internal {
        _early(c, _sel(IZetherPoolVerifier.BadProof.selector));
    }

    /// The parties' `pending` on `t` hold `n`, `x` and `f`.
    function _hold(address t, uint256 n, uint256 x, uint256 f) internal view {
        NormalZetherToken z = NormalZetherToken(t);
        assertTrue(_holds(z, bob, n, false), "the payee");
        assertTrue(_holds(z, taxU, x, false), "the tax account");
        assertTrue(_holds(z, dave, f, false), "the fee's payee");
    }

    function _map(address t, bytes32 seller, bytes32 account) internal {
        IConfidentialTax(t).setTaxAccountOf(seller, account, _word(t));
    }

    function _retire(address t, uint8 id) internal {
        bytes32 w = _word(t);
        vm.prank(issuer);
        IConfidentialTax(t).retireConfTaxClass(id, w);
    }

    function _minAmt(address t, uint64 v) internal {
        bytes32 w = _word(t);
        vm.prank(issuer);
        IConfidentialTax(t).setConfMinAmt(v, w);
    }

    /// The envelopes' stored bytes of `c`.
    function _envelopeData(TCall memory c) internal pure returns (bytes memory d) {
        if (c.envelopePayee.length != 0) d = bytes.concat(c.envelopePayee, bytes8(c.p.kemVersionPayee));
        if (c.envelopeTax.length != 0) d = bytes.concat(d, c.envelopeTax, bytes8(c.p.kemVersionTax));
    }
}

contract PoolWithdrawTaxTest is PoolTaxTestBase {
    // ------------------------------------------------------------------ P6: it lands

    /// Every honest row, on both kinds: each tax mode, each fee mode, the envelopes, the auditor's modes, circuits 8 and 15.
    function test_lands_perForm() public {
        uint256 snap = vm.snapshotState();
        uint256 seen;
        for (uint256 i; i < trows.length; ++i) {
            TRow memory r = trows[i];
            if (bytes(r.forge).length != 0 || bytes(r.afterRow).length != 0) continue;
            TCall memory c = _ready(r.name);
            _landed(c, r);
            ++seen;
            vm.revertToState(snap);
        }
        assertEq(seen, 17);
    }

    function _landed(TCall memory c, TRow memory r) internal {
        NormalZetherToken z = NormalZetherToken(c.t);
        (uint256 s, uint256 b) = (z.totalShielded(), z.balanceOf(RELAYER));
        _pay(c);
        _hold(c.t, NET, _tax(r), _hiddenFee(r));
        assertEq(_pool(c.t).poolNullifier(c.p.nullifier).kind, ZetherPoolTypes.SPEND_PAY_WITH_TAX, "kind 4");
        assertEq(s - z.totalShielded(), _publicFee(r), "the credits move no unit, the public fee leaves");
        assertEq(z.balanceOf(RELAYER) - b, r.relayer == MetaTxLib.pad(RELAYER) ? 5 * SCALE : 0, "the relayer's fee");
        assertEq(z.balanceOf(MetaTxLib.SHIELD_POOL), z.totalShielded() * SCALE, "backed");
    }

    /// ABS-0009: the taxed payment (circuit 8; circuit 15 with the auditor link) reads no word of the list or of an assignment
    /// of its parties.
    function test_listAndAssignments_notRead() public {
        string[2] memory names = ["t2_d_payee", "dear"];
        bytes32[] memory uas = new bytes32[](3);
        (uas[0], uas[1], uas[2]) = (_id(bob), _id(taxU), _id(dave));
        for (uint256 i; i < 2; ++i) {
            TCall memory c = _ready(names[i]);
            _assignAll(c.t, uas);
            vm.record();
            _pay(c);
            _noListRead(c.t, uas);
        }
    }

    /// The change note of a taxed payment is spent by the next one.
    function test_changeNote_spent() public {
        _pay(_ready("t1"));
        _pay(_ready("spends_change"));
        _hold(t10, NET + 100, 70, 0);
    }

    function test_PoolPayWithTaxCtxTypehashIsPinned() public view {
        bytes32 th = 0x78fcb39fe16ab304b2dbeaaf756dde2c6975d2e09168bcebbb96c1c5f29df2df;
        assertEq(ZetherPoolTaxLib.TH_CTX, th);
        string memory j = vm.readFile("../vectors/typed/typed_ops.json");
        string memory o = ".ops.ZetherPoolPayWithTaxCtx";
        assertEq(vm.parseJsonBytes32(j, string.concat(o, ".typehash")), th);
        assertEq(keccak256(bytes(vm.parseJsonString(j, string.concat(o, ".typeString")))), th);
        // the digest of the two rows: with both envelopes and with none
        bytes32 sep = vm.parseJsonBytes32(j, string.concat(o, ".domains.zether.domainSeparator"));
        string[2] memory at = [o, string.concat(o, ".domains.zether.withoutEnvelopes")];
        for (uint256 i; i < 2; ++i) {
            string memory m = string.concat(at[i], ".message");
            ZetherPoolTaxLib.CtxHashes memory h = ZetherPoolTaxLib.CtxHashes(
                vm.parseJsonBytes32(j, string.concat(m, ".envHash")),
                vm.parseJsonBytes32(j, string.concat(m, ".creditHash")),
                vm.parseJsonBytes32(j, string.concat(m, ".memoHash")),
                vm.parseJsonBytes32(j, string.concat(m, ".deliveryHash")),
                vm.parseJsonBytes32(j, string.concat(m, ".auditorLinkHash"))
            );
            assertEq(h.env == 0, i == 1, "one row with envelopes, one without");
            string memory d = i == 0 ? string.concat(o, ".domains.zether.digest") : string.concat(at[i], ".digest");
            assertEq(dh.digest(sep, _message(j, m), h), vm.parseJsonBytes32(j, d), "the digest");
        }
    }

    function _message(string memory j, string memory m)
        private
        pure
        returns (ZetherPoolTypes.ZetherPoolPayWithTax memory p)
    {
        string[23] memory k = [
            "chainUid",
            "root",
            "aspRoot",
            "nullifier",
            "changeLeaf",
            "wMemo",
            "relayer",
            "fee",
            "validUntilBlock",
            "payee",
            "taxAccount",
            "feePayee",
            "taxRateLo",
            "taxFloor",
            "taxRateHi",
            "taxCap",
            "minAmt",
            "feeRateLo",
            "feeFloor",
            "payId",
            "kemVersionPayee",
            "kemVersionTax",
            "taxClass"
        ];
        bytes memory b;
        for (uint256 i; i < 23; ++i) {
            b = bytes.concat(b, bytes32(vm.parseJsonUint(j, string.concat(m, ".p.", k[i]))));
        }
        return abi.decode(b, (ZetherPoolTypes.ZetherPoolPayWithTax));
    }

    function test_ZetherPoolPayWithTaxTypehashIsPinned() public pure {
        assertEq(ZetherPoolTaxLib.TH_PAY, 0x4c26c9fed6dee4ec0c7e423f53c8c0171b8a04ef2a8eba5133843eb0866e58ac);
    }

    /// Anyone sends it: the proof is the authority, the fee goes to the relayer the proof names.
    function test_sentByAnyone() public {
        TCall memory c = _ready("t1");
        vm.prank(address(0xA17));
        (bool ok,) = c.t.call(_data(c));
        assertTrue(ok);
        assertEq(NormalZetherToken(t10).balanceOf(RELAYER), 5 * SCALE, "the named relayer's");
        assertEq(NormalZetherToken(t10).balanceOf(address(0xA17)), 0);
        _hold(t10, NET, 60, 0);
    }

    /// The nullifier record but its kind, the ordered spends, the leaf, the root ring and `totalShielded` after it equal those
    /// after a plain hidden withdraw of the same note with `w = N + T + F`.
    function test_noteSide_asHiddenWithdraw() public {
        TCall memory c = _ready("as_plain");
        HRow memory r = _plain();
        assertEq(r.w.nullifier, c.p.nullifier, "one note");
        assertEq(r.w.changeLeaf, c.p.changeLeaf, "one change");
        assertEq(r.w.wMemo, c.p.wMemo, "one w");
        uint256 snap = vm.snapshotState();
        _send(r);
        (bytes memory plain, uint8 k3) = _noteSide(c.p.nullifier);
        vm.revertToState(snap);
        _pay(c);
        (bytes memory taxed, uint8 k4) = _noteSide(c.p.nullifier);
        assertEq(k3, ZetherPoolTypes.SPEND_WITHDRAW_HIDDEN);
        assertEq(k4, ZetherPoolTypes.SPEND_PAY_WITH_TAX);
        assertEq(taxed, plain, "the note side");
    }

    function _noteSide(bytes32 nf) private view returns (bytes memory b, uint8 kind) {
        ZetherPoolTypes.ZetherPoolNullifierRecord memory n = _pool(t10).poolNullifier(nf);
        (kind, n.kind) = (n.kind, 0);
        (ZetherPoolTypes.ZetherPoolSpendRecord[] memory s, uint64 count) = _pool(t10).poolSpends(0, 100);
        (bytes32[30] memory roots, uint64 seq) = _pool(t10).poolRoots();
        assertEq(s[count - 1].nullifier, nf);
        b = abi.encode(n, count, _pool(t10).poolLeaves(0, 100), roots, seq, NormalZetherToken(t10).totalShielded());
        b = bytes.concat(b, abi.encode(NormalZetherToken(t10).balanceOf(RELAYER)));
    }

    /// Per leg `pending += (c_j, dW)`, one credit each.
    function test_credits_eachLeg() public {
        _pay(_ready("t1")); // an earlier credit, so the sum is seen
        TCall memory c = _ready("t1_c_both");
        User[3] memory us = [bob, taxU, dave];
        IZetherToken.G1[3] memory cs = [c.credit.net.c, c.credit.tax.c, c.credit.relayFee.c];
        IZetherToken.AccountState[3] memory a;
        for (uint256 i; i < 3; ++i) {
            a[i] = _pending(t10, us[i]);
        }
        _pay(c);
        for (uint256 i; i < 3; ++i) {
            IZetherToken.AccountState memory b = _pending(t10, us[i]);
            assertEq(b.pendingC, ver.g1Add(a[i].pendingC, abi.encode(cs[i])), "c");
            assertEq(b.pendingD, ver.g1Add(a[i].pendingD, abi.encode(c.credit.dW)), "dW");
            assertEq(b.pendingSeq, a[i].pendingSeq + 1);
            assertEq(b.accSeq, a[i].accSeq, "acc untouched");
        }
    }

    function _leg(User memory u, ZetherPoolTypes.ZetherPoolTaxCreditLeg memory l, IZetherToken.G1 memory dW)
        private
        pure
        returns (bytes memory)
    {
        return bytes.concat(u.y, abi.encode(l.c, dW), abi.encode(l.cA, l.dA));
    }

    /// Per leg `Y ‖ c ‖ dW ‖ cA ‖ dA`, under its epoch and that epoch's auditor key, after a rotation too; never `poolCredit`.
    function test_creditRecord_perLeg() public {
        TCall memory c = _ready("t1_c_both");
        _pay(c);
        bytes memory want = bytes.concat(
            _leg(bob, c.credit.net, c.credit.dW),
            _leg(taxU, c.credit.tax, c.credit.dW),
            _leg(dave, c.credit.relayFee, c.credit.dW)
        );
        bytes memory key = NormalZetherToken(t10).auditorKey();
        for (uint256 i; i < 2; ++i) {
            ZetherPoolTypes.ZetherPoolTaxedSpend memory s = _tx(t10).poolTaxed(c.p.nullifier);
            assertEq(s.creditRecord, want);
            assertEq(s.keyEpoch, 0);
            assertEq(s.auditorKey, key, "the landing's auditor key");
            if (i == 0) _auditorIs(t10, 0xB0D1E5, 1);
        }
        assertTrue(keccak256(NormalZetherToken(t10).auditorKey()) != keccak256(key), "control: rotated");
        ZetherPoolTypes.ZetherPoolCreditRecord memory none;
        assertEq(abi.encode(_pool(t10).poolCredit(c.p.nullifier)), abi.encode(none), "nothing under poolCredits");
        c = _ready("optional_without");
        _pay(c);
        assertEq(_tx(tOpt).poolTaxed(c.p.nullifier).creditRecord.length, 3 * 640, "the absent copies as O");
    }

    function _record(TCall memory c) private view returns (ZetherPoolTypes.ZetherPoolTaxRecord memory) {
        return _tx(c.t).poolTaxed(c.p.nullifier).tax;
    }

    function test_taxRecord_fields() public {
        string[4] memory names = ["t1_c_both", "class2", "optional_without", "dear"];
        for (uint256 i; i < 4; ++i) {
            TRow memory r = trows[_indexOf(names[i])];
            TCall memory c = _ready(names[i]);
            _pay(c);
            ZetherPoolTypes.ZetherPoolTaxRecord memory t = _record(c);
            assertEq(t.taxClass, r.class);
            assertEq(t.feeLeg, r.f != 0);
            assertEq(t.auditorOn, r.copies);
            assertEq(t.envelopePayee, r.env & 1 != 0);
            assertEq(t.envelopeTax, r.env & 2 != 0);
            assertEq(t.payee, _id(bob));
            assertEq(t.taxAccount, _id(taxU));
            assertEq(t.feePayee, r.f == 0 ? bytes32(0) : _id(dave));
            assertEq(t.payId, c.p.payId);
            assertEq(abi.encodePacked(t.splitMemo), c.splitMemo);
            assertEq(t.envelopeData == address(0), r.env == 0);
            assertEq(_tx(c.t).poolTaxed(c.p.nullifier).envelopes, _envelopeData(c));
        }
    }

    /// The library runs on the token's storage and never on its own (CTR-ZTH-0094).
    function test_delegatecallContext() public {
        address lib = address(ZetherPoolTaxLib);
        assertGt(lib.code.length, 0);
        TCall memory c = _ready("t1");
        vm.record();
        _pay(c);
        (bytes32[] memory r, bytes32[] memory w) = vm.accesses(lib);
        assertEq(r.length + w.length, 0, "nothing of the library's own");
        (r, w) = vm.accesses(t10);
        assertGt(w.length, 0, "the token's storage");
    }

    function test_events_noAmount() public {
        TCall memory c = _ready("t1_c_both");
        uint32 at = uint32(_pool(t10).poolNextIndex());
        vm.expectEmit(true, true, true, true, t10);
        emit IZetherPoolTax.PoolPaidWithTax(c.p.nullifier, _id(bob), _id(taxU), _id(dave), 0, 0, at, c.p.payId, 1);
        _pay(c);
        c = _ready("t2_d_payee"); // with a relayer and a public fee
        bytes32 r = MetaTxLib.pad(RELAYER);
        vm.expectEmit(true, true, true, true, t10);
        emit IZetherPoolTax.PoolPaidWithTax(c.p.nullifier, _id(bob), _id(taxU), _id(dave), r, 5, at + 1, c.p.payId, 1);
        _pay(c);
    }

    /// PFS-0007: each leg's credit is indexed by the payment's nullifier (0 before the round), and the record under it holds the
    /// leg of the receiver's own key with its amount, no log read; no transfer has that word.
    function test_creditIndex_poolPaymentNamesItsNullifier() public {
        TCall memory c = _ready("t1_c_both");
        User[3] memory us = [bob, taxU, dave];
        for (uint256 i; i < 3; ++i) {
            for (uint256 k = i; k < 2; ++k) {
                _fund(NormalZetherToken(t10), us[i], 7); // two shields, one, none: no leg at another leg's number
            }
        }
        _pay(c);
        for (uint256 i; i < 3; ++i) {
            uint64 seq = _pending(t10, us[i]).pendingSeq;
            assertEq(seq, 3 - i, "control: credited, each at a number of its own");
            bytes32 nf = IZetherToken(t10).creditAt(us[i].ua, seq);
            assertEq(nf, c.p.nullifier, "the payment's nullifier");
            _noShield(t10, us[i].ua, seq);
            assertEq(_pool(t10).poolNullifier(nf).kind, ZetherPoolTypes.SPEND_PAY_WITH_TAX, "a spend's record");
            (bytes32 from,) = IZetherToken(t10).entryOrigin(nf);
            assertEq(from, 0, "no transfer's");
            _readsLeg(_tx(t10).poolTaxed(nf).creditRecord, i, us[i], i == 0 ? NET : i == 1 ? 60 : 5);
        }
        c.p.nullifier = 0;
        vm.expectRevert(IZetherPool.NullifierZero.selector);
        _pay(c);
    }

    /// ZPX-0012 on circuit 15: the delivery and the auditor link read back equal the call's, the delivery names the change's
    /// leaf, and the link, the credit and the auditor key keep the epoch of the landing, at epoch 0 and 1, after a rotation too.
    function test_deliveryAndLink_readBack_atTheLandingsEpoch() public {
        string[2] memory names = ["dear", "dear_epoch1"];
        for (uint32 e; e < 2; ++e) {
            TCall memory c = _ready(names[e]);
            uint32 at = uint32(_pool(c.t).poolNextIndex());
            uint32 n = uint32(_pool(c.t).poolDeliveryCount());
            _pay(c);
            assertEq(_pool(c.t).poolDeliveryCount(), n + 1, "one delivery");
            ZetherPoolTypes.ZetherPoolDeliveryRecord memory d = _pool(c.t).poolDeliveries(n, 1)[0];
            assertEq(d.leafIndex, at, "the change's leaf");
            assertEq(abi.encode(d.delivery), abi.encode(c.delivery), "the delivery");
            bytes memory key = NormalZetherToken(c.t).auditorKey();
            for (uint32 i; i < 2; ++i) {
                ZetherPoolTypes.ZetherPoolAuditorLinkRecord memory a = _pool(c.t).poolAuditorLink(c.p.nullifier);
                assertEq(abi.encode(a.cA, a.dA, a.cCp), abi.encode(c.link.cA, c.link.dA, c.link.cCp), "the link");
                assertEq(a.keyEpoch, e, "the link's epoch");
                ZetherPoolTypes.ZetherPoolTaxedSpend memory s = _tx(c.t).poolTaxed(c.p.nullifier);
                assertEq(s.keyEpoch, e, "the credit's epoch");
                assertEq(s.auditorKey, key, "the landing's auditor key");
                if (i == 0) _auditorIs(c.t, 0xB0D1E6, e + 1);
            }
            assertTrue(keccak256(NormalZetherToken(c.t).auditorKey()) != keccak256(key), "control: rotated");
        }
    }

    // ------------------------------------------------------------------ P7: the circuit and the two entries

    /// The token's hidden-withdraw circuit alone: 8 and 15; a proof of the public-amount circuit is `BadProof`.
    function test_taxEntry_selectsHiddenIdOnly() public {
        string[2] memory names = ["t1", "dear"];
        for (uint256 i; i < 2; ++i) {
            TCall memory c = _ready(names[i]);
            vm.expectCall(
                _set(SET_OK), abi.encodeWithSelector(IZetherPoolVerifier.verify.selector, uint8(i == 0 ? 8 : 15))
            );
            _pay(c);
        }
        TCall memory d = _ready("t2_d_payee");
        d.proof = vm.parseJsonBytes(vm.readFile(_path(WITHDRAWS)), ".rows[0].proof"); // circuit 0's
        _refused(d, _sel(IZetherPoolVerifier.BadProof.selector));
    }

    function test_plainProof_refusedByTaxEntry() public {
        TCall memory c = _ready("as_plain");
        HRow memory r = _plain();
        TCall memory d = _copyOf(c);
        (d.proof, d.credit.cCpW) = (r.proof, r.credit.cCpW);
        _refused(d, _sel(IZetherPoolVerifier.BadProof.selector));
        uint256 snap = vm.snapshotState();
        _send(r); // control: that proof under its own entry
        vm.revertToState(snap);
        _pay(c); // control
    }

    function test_taxProof_refusedByPlainEntry() public {
        TCall memory c = _ready("as_plain");
        HRow memory r = _plain();
        (r.proof, r.credit.cCpW) = (c.proof, c.credit.cCpW);
        bytes32 s = _state(t10);
        vm.expectRevert(_sel(IZetherPoolVerifier.BadProof.selector));
        _send(r);
        assertEq(_state(t10), s);
        uint256 snap = vm.snapshotState();
        _send(_plain()); // control
        vm.revertToState(snap);
        _pay(c); // control
    }

    function test_nullifier_spentOnce_acrossEntries() public {
        TCall memory c = _ready("as_plain");
        HRow memory r = _plain();
        bytes memory spent = _sel(IZetherPool.NullifierSpent.selector);
        uint256 snap = vm.snapshotState();
        _pay(c);
        _refused(c, spent);
        vm.expectRevert(spent);
        _send(r);
        vm.revertToState(snap);
        _send(r);
        _refused(c, spent);
        vm.expectRevert(spent);
        _send(r);
    }

    // ------------------------------------------------------------------ P7: the checks in order (ZPX-0011)

    /// One call that fails every check, repaired one check at a time from the first: each answers in its place.
    function test_checksInOrder() public {
        TCall memory good = _ready("t2_d_payee");
        _class(t10, 2, 1, 0, 0, false, 0);
        for (uint256 i; i < 25; ++i) {
            uint256 snap = vm.snapshotState();
            TCall memory c = _copyOf(good);
            bytes memory err;
            for (uint256 k = 25; k > i; --k) {
                err = _break(c, k - 1);
            }
            _early(c, err);
            vm.revertToState(snap);
        }
        _reaches(good);
        _pay(good); // control
    }

    /// Breaks check `k` of `c` (a later one may be broken already) and returns its refusal.
    function _break(TCall memory c, uint256 k) private returns (bytes memory) {
        if (k == 0) {
            (, bytes32 uid) = _separator(c.t);
            c.p.chainUid = FOREIGN;
            return abi.encodeWithSelector(IAdmin.ChainUidMismatch.selector, uid, FOREIGN);
        }
        if (k == 1) {
            c.p.validUntilBlock = uint64(block.number - 1);
            return abi.encodeWithSelector(IZetherPool.Expired.selector, c.p.validUntilBlock);
        }
        if (k == 2) {
            uint64 until = uint64(block.timestamp + 1 days);
            bytes32 w = _word(c.t);
            vm.prank(issuer);
            IRegulatedToken(c.t).pause(bytes32(uint256(1)), until, w);
            return abi.encodeWithSelector(IRegulatedToken.TokenPaused.selector, until);
        }
        if (k == 3) {
            bytes32 w = _word(c.t);
            vm.prank(address(0x0A11));
            IGovernance(c.t).disableFeature(GovernanceBits.TAX, w);
            return abi.encodeWithSelector(IGovernance.FeatureNotSet.selector, GovernanceBits.TAX);
        }
        if (k == 4) {
            _retireAll(c.t);
            return _sel(IConfidentialTax.ConfTaxNotConfigured.selector);
        }
        return k < 14 ? _breakTerms(c, k) : _breakSpend(c, k);
    }

    function _retireAll(address t) private {
        for (uint8 id = 1; id < 3; ++id) {
            if (IConfidentialTax(t).confTaxClass(id).retiresAt == 0) _retire(t, id);
        }
    }

    function _breakTerms(TCall memory c, uint256 k) private returns (bytes memory) {
        if (k == 5) {
            c.p.taxClass = 7;
            return abi.encodeWithSelector(IConfidentialTax.ConfTaxClassUnknown.selector, 7);
        }
        if (k == 6) {
            _retire(c.t, 1);
            return abi.encodeWithSelector(IConfidentialTax.ConfTaxClassRetired.selector, 1);
        }
        if (k == 7) {
            c.p.taxRateLo += 1;
            return _sel(IConfidentialTax.TaxTermsMismatch.selector);
        }
        if (k == 8) {
            c.p.taxAccount = _id(alice);
            return abi.encodeWithSelector(
                IConfidentialTax.TaxAccountMismatch.selector, IConfidentialTax(c.t).taxAccountOf(c.p.payee), _id(alice)
            );
        }
        if (k == 9) {
            c.p.feeFloor += 1;
            return _sel(IConfidentialTax.FeeFloorMismatch.selector);
        }
        if (k == 10) {
            c.p.payee = keccak256("nobody");
            return abi.encodeWithSelector(IZetherToken.AccountNotRegistered.selector, c.p.payee);
        }
        if (k == 11) {
            c.p.feePayee = c.p.payee == _id(bob) ? _id(bob) : keccak256("nobody");
            return abi.encodeWithSelector(IZetherToken.DuplicateRecipient.selector, _id(bob));
        }
        if (k == 12) {
            c.p.relayer = MetaTxLib.pad(c.t);
            return _sel(IZetherPool.PoolPayee.selector);
        }
        c.p.wMemo = bytes32(R);
        return _sel(IZetherPool.NotAField.selector);
    }

    function _breakSpend(TCall memory c, uint256 k) private returns (bytes memory) {
        if (k == 14) {
            _treeFull(c.t);
            return _sel(IZetherPool.TreeFull.selector);
        }
        if (k == 15) {
            c.p.root = bytes32(uint256(0xBAD));
            return _sel(IZetherPool.UnknownRoot.selector);
        }
        if (k == 16) {
            c.p.aspRoot = bytes32(uint256(1));
            return _sel(IZetherPool.AspRootForbidden.selector);
        }
        if (k == 17) {
            c.delivery.kemScheme = 1;
            return _sel(IZetherPool.DeliveryForbidden.selector);
        }
        if (k == 18) {
            c.link.zL = 1;
            return _sel(IZetherPool.AuditorLinkForbidden.selector);
        }
        if (k == 19) {
            delete c.credit.tax.cA;
            return _sel(IZetherPool.PoolAuditorCopy.selector);
        }
        if (k == 20) {
            delete c.credit.dW;
            return _sel(IZetherPool.BadCredit.selector);
        }
        if (k == 21) {
            c.splitMemo = new bytes(23);
            return abi.encodeWithSelector(IZetherToken.BadPayload.selector, 23);
        }
        if (k == 22) {
            c.envelopePayee = new bytes(1679);
            return abi.encodeWithSelector(IZetherTaxToken.PayEnvelopeLength.selector, uint8(0), 1679);
        }
        bytes32 at = k == 23 ? c.p.relayer : _id(taxU);
        if (k == 24 || at == MetaTxLib.pad(RELAYER)) _freeze(c.t, at);
        return abi.encodeWithSelector(IRegulatedToken.FeeRecipientFrozen.selector, at);
    }

    function _freeze(address t, bytes32 a) internal {
        bytes32 w = _word(t);
        vm.prank(issuer);
        IRegulatedToken(t).freeze(a, bytes32(uint256(1)), 0, w);
    }

    /// `nextIndex` at 2^32 (`PoolWithdraw.t.sol`'s).
    function _treeFull(address t) internal {
        bytes32 at = bytes32(uint256(ZetherPoolStore.SLOT) + 5); // `PoolWithdraw.t.sol`'s `COUNTERS`
        uint256 x = uint256(vm.load(t, at));
        vm.store(t, at, bytes32((x & ~uint256(type(uint64).max)) | (uint256(1) << 32)));
    }

    /// The step-7 refusals, each beside the call that lands.
    function test_verify_refusals() public {
        TCall memory c = _ready("dear");
        TCall memory d = _copyOf(c);
        d.proof[100] ^= 0x01;
        _refused(d, _sel(IZetherPoolVerifier.BadProof.selector));
        d = _copyOf(c);
        d.link.pok.zV ^= 1;
        _refused(d, _sel(IZetherPool.BadOpeningPok.selector));
        d = _copyOf(c);
        d.sigma.tax.zT = addmod(d.sigma.tax.zT, 1, R);
        _refused(d, _sel(IZetherPoolTax.BadTaxSigma.selector));
        d = _copyOf(c);
        d.ranges[2207] ^= 0x01; // a scalar of the first range proof
        _refused(d, _sel(IZetherPoolTax.BadTaxSigma.selector));
        d = _copyOf(c);
        d.sigma.pok.zR0 = addmod(d.sigma.pok.zR0, 1, R);
        _refused(d, _sel(IZetherPool.BadOpeningPok.selector));
        _pay(c); // control
    }

    /// The other association and link rules, on circuit 15.
    function test_dear_spendRules() public {
        TCall memory c = _ready("dear");
        TCall memory d = _copyOf(c);
        d.p.aspRoot = 0;
        _early(d, _sel(IZetherPool.UnknownAspRoot.selector));
        d = _copyOf(c);
        delete d.link;
        _early(d, _sel(IZetherPool.AuditorLinkRequired.selector));
        d = _copyOf(c);
        d.delivery.creatorMemo = new bytes(48);
        _early(d, _sel(IZetherPool.DeliveryMalformed.selector));
        _reaches(c);
    }

    /// Under `NAMED_ASP` an association root its ASP never posted is refused; posted, the call reaches the proof.
    function test_namedAsp_unpostedRoot_refused() public {
        IFactoryToken.ZetherPoolConfig memory z = _zp(1);
        (z.associationMode, z.aspUA) = (2, _id(bob));
        TCall memory c = _ready("t1");
        c.t = _ttokenOf(10, 1, false, z, 0x280, 1);
        (bytes32 sep, bytes32 uid) = _separator(c.t);
        (bytes32[30] memory roots, uint64 n) = _pool(c.t).poolRoots();
        (c.p.chainUid, c.p.root, c.p.aspRoot) = (uid, roots[(n - 1) % 30], bytes32(uint256(0xA59)));
        _early(c, _sel(IZetherPool.UnknownAspRoot.selector));
        bytes32 d = th.aspRoot(ZetherPoolLib.Typed(sep, uid), c.p.aspRoot, 1, VUB);
        IUARegistry.UASig memory s;
        s.signature = ZetherKeys.schnorr(bob.x, reg.uaMessage(_zkind(), UAKinds.PURPOSE_ZETHER_POOL, d), bls);
        _pool(c.t).mtxPoolSetAspRoot(c.p.aspRoot, 1, VUB, s);
        _reaches(c); // control
    }

    /// Each word of the context changed after proving, state changed with it where the token compares it.
    function test_eachCtxFieldBound() public {
        TCall memory c = _ready("t2_d_payee");
        uint256 snap = vm.snapshotState();
        for (uint256 i; i < 22; ++i) {
            TCall memory d = _copyOf(c);
            _change(d, i);
            _refused(d, _sel(IZetherPoolVerifier.BadProof.selector));
            vm.revertToState(snap);
        }
        _pay(c); // control
        c = _ready("dear");
        for (uint256 i; i < 3; ++i) {
            TCall memory d = _copyOf(c);
            if (i == 0) d.delivery.sealedNote[3] ^= 0x01;
            else if (i == 1) d.link.cA = d.link.dA;
            else d.p.aspRoot = _otherAssocRoot();
            _refused(d, _sel(IZetherPoolVerifier.BadProof.selector));
        }
        _pay(c); // control
    }

    function _change(TCall memory d, uint256 i) private {
        ZetherPoolTypes.ZetherPoolPayWithTax memory p = d.p;
        address t = d.t;
        if (i == 0) p.root = _otherRoot(t);
        else if (i == 1) p.nullifier = bytes32(uint256(p.nullifier) ^ 1);
        else if (i == 2) p.changeLeaf = bytes32(uint256(p.changeLeaf) ^ 1);
        else if (i == 3) p.wMemo = bytes32(uint256(p.wMemo) ^ 1);
        else if (i == 4) p.relayer = MetaTxLib.pad(address(0x4E1B));
        else if (i == 5) p.fee += 1;
        else if (i == 6) p.validUntilBlock -= 1;
        else if (i == 7) p.payee = _id(carol);
        else if (i == 8) _map(t, p.payee, p.taxAccount = _id(carol));
        else if (i == 9) p.feePayee = _id(carol);
        else if (i == 10) _class(t, 1, 2, p.taxRateLo = 70_000, 120_000, true, 0);
        else if (i == 11) _class(t, 1, 2, 80_000, p.taxRateHi = 130_000, true, 0);
        else if (i == 12) _minAmt(t, p.minAmt = 7);
        else if (i == 13) _floors(t, p.feeRateLo = 4000, 0);
        else if (i == 14) _floors(t, p.feeRateLo = 0, p.feeFloor = 3);
        else if (i == 15) p.payId = keccak256("another");
        else if (i == 16) p.kemVersionPayee += 1;
        else if (i == 17) d.envelopePayee[9] ^= 0x01;
        else if (i == 18) (d.envelopeTax, p.kemVersionTax) = (d.envelopePayee, 3);
        else if (i == 19) d.splitMemo[3] ^= 0x01;
        else if (i == 20) d.credit.net.v = d.credit.tax.v;
        else _t3(t, p);
    }

    /// Class 1 becomes T3 with floor 5: `taxFloor` and `taxCap` move with the rates.
    function _t3(address t, ZetherPoolTypes.ZetherPoolPayWithTax memory p) private {
        _class(t, 1, 3, 0, 0, false, 5);
        (p.taxRateLo, p.taxFloor, p.taxRateHi, p.taxCap) = (0, 5, 1_000_000, type(uint64).max);
    }

    /// Another root of the note tree's window.
    function _otherRoot(address t) private view returns (bytes32) {
        (bytes32[30] memory roots,) = _pool(t).poolRoots();
        return roots[2];
    }

    function _otherAssocRoot() private view returns (bytes32) {
        (bytes32[30] memory roots,,) = _pool(tDear).poolAssocRoots();
        return roots[2];
    }

    function test_envelope_changedAfterProving() public {
        TCall memory c = _ready("t1_c_both");
        for (uint256 i; i < 4; ++i) {
            TCall memory d = _copyOf(c);
            if (i == 0) d.envelopePayee[1679] ^= 0x01;
            else if (i == 1) d.envelopeTax[0] ^= 0x01;
            else if (i == 2) d.p.kemVersionPayee = 9;
            else d.p.kemVersionTax = 9;
            _refused(d, _sel(IZetherPoolVerifier.BadProof.selector));
        }
        _pay(c); // control
    }

    function test_splitMemo_alteredByRelayer() public {
        TCall memory c = _ready("t1");
        for (uint256 i; i < 24; i += 7) {
            TCall memory d = _copyOf(c);
            d.splitMemo[i] ^= 0x80;
            _refused(d, _sel(IZetherPoolVerifier.BadProof.selector));
        }
        _pay(c); // control
    }

    /// A valid auditor link and its opening proof made for the digest of a plain hidden withdraw of the same note.
    function test_auditorLink_fromPlainDigest_refused() public {
        _refused(_ready("dear_plain_link"), _sel(IZetherPool.BadAuditorLink.selector));
        _pay(_ready("dear")); // control: a link made for this entry's digest
    }

    function test_openingPok_fromPlainWithdraw_refused() public {
        TCall memory c = _ready("as_plain");
        TCall memory d = _copyOf(c);
        d.sigma.pok = _plain().sigma.pok;
        _refused(d, _sel(IZetherPool.BadOpeningPok.selector));
        _pay(c); // control
    }

    // ------------------------------------------------------------------ P7: the auditor's copies

    function test_auditorCopies_allOrNone() public {
        bytes memory e = _sel(IZetherPool.PoolAuditorCopy.selector);
        TCall memory c = _ready("optional_with");
        for (uint256 i; i < 7; ++i) {
            TCall memory d = _copyOf(c);
            if (i == 0) delete d.credit.net.cA;
            else if (i == 1) delete d.credit.net.dA;
            else if (i == 2) delete d.credit.tax.cA;
            else if (i == 3) delete d.credit.tax.dA;
            else if (i == 4) delete d.credit.relayFee.cA;
            else if (i == 5) delete d.credit.relayFee.dA;
            else d.credit.relayFee.cA = d.credit.relayFee.dA = IZetherToken.G1(0, 0, 0, 0); // one leg's whole copy
            _early(d, e);
        }
        _reaches(c); // control: every copy
        _reaches(_ready("optional_without")); // control: none
        TCall memory full = _ready("t1");
        _strip(full);
        _early(full, e); // FULL without the copies
        c = _ready("none");
        c.credit.net.cA = c.credit.net.c;
        _early(c, e); // NONE with one
    }

    function _strip(TCall memory c) private pure {
        delete c.credit.net.cA;
        delete c.credit.net.dA;
        delete c.credit.tax.cA;
        delete c.credit.tax.dA;
    }

    /// One blinding point `dA` on two legs: the ratio of their amounts would be public.
    function test_auditorCopiesDistinct() public {
        TCall memory c = _ready("same_copy");
        assertEq(abi.encode(c.credit.net.dA), abi.encode(c.credit.relayFee.dA), "the fixture");
        _refused(c, _sel(IZetherPoolTax.BadTaxSigma.selector));
        _pay(_ready("as_plain")); // control: the same form with its own points
    }

    function test_auditorOptional_bothChoicesLand() public {
        TCall memory c = _ready("optional_with");
        _pay(c);
        assertTrue(_record(c).auditorOn);
        c = _ready("optional_without");
        _pay(c);
        assertFalse(_record(c).auditorOn);
        _hold(tOpt, 2 * NET, 120, 10);
    }

    function _asParty(string memory name) private {
        TCall memory c = _ready(name);
        uint256[3] memory xs = [bob.x, taxU.x, dave.x];
        uint256 snap = vm.snapshotState();
        for (uint256 i; i < 3; ++i) {
            _auditorIs(tOpt, xs[i], 1);
            _early(c, _sel(IZetherToken.AuditorKeyAsParty.selector));
            vm.revertToState(snap);
        }
        _auditorIs(tOpt, 0xB0D1E5, 1); // control: another auditor key
        _reaches(c);
        vm.revertToState(snap);
    }

    /// The token's auditor key is a party's: refused with the copies and without them.
    function test_auditorKeyAsParty() public {
        _asParty("optional_with");
    }

    function test_auditorKeyAsParty_withoutCopies() public {
        _asParty("optional_without");
    }

    // ------------------------------------------------------------------ P7: the class, the parties, the fields

    /// A payment lands in the live class it names; an unknown and a retired one are refused by name.
    function test_class_payerNamed() public {
        TCall memory one = _ready("t1");
        TCall memory two = _ready("class2");
        _class(t10, 3, 3, 0, 0, false, 5);
        _pay(one);
        _pay(two);
        assertEq(_record(one).taxClass, 1);
        assertEq(_record(two).taxClass, 2, "with three live classes");
        TCall memory c = _ready("t1_c_both");
        c.p.taxClass = 4;
        _early(c, abi.encodeWithSelector(IConfidentialTax.ConfTaxClassUnknown.selector, 4));
        c.p.taxClass = 0;
        _early(c, abi.encodeWithSelector(IConfidentialTax.ConfTaxClassUnknown.selector, 0));
        c.p.taxClass = 1;
        _reaches(c);
        _retire(t10, 1);
        _early(c, abi.encodeWithSelector(IConfidentialTax.ConfTaxClassRetired.selector, 1));
    }

    /// ZPX-0011 step 2: each of the five words that is not the one in force.
    function test_termsMismatch_refused() public {
        TCall memory c = _ready("t1");
        _minAmt(t10, 10);
        c.p.minAmt = 10;
        _reaches(c);
        for (uint256 i; i < 5; ++i) {
            TCall memory d = _copyOf(c);
            if (i == 0) d.p.taxRateLo -= 1;
            else if (i == 1) d.p.taxFloor += 1;
            else if (i == 2) d.p.taxRateHi += 1;
            else if (i == 3) d.p.taxCap += 1;
            else d.p.minAmt -= 1;
            _early(d, _sel(IConfidentialTax.TaxTermsMismatch.selector));
        }
    }

    function test_feeFloorMismatch_refused() public {
        TCall memory c = _ready("t1_c_both");
        _reaches(c);
        c.p.feeRateLo = 1;
        _early(c, _sel(IConfidentialTax.FeeFloorMismatch.selector));
        (c.p.feeRateLo, c.p.feeFloor) = (0, c.p.feeFloor - 1);
        _early(c, _sel(IConfidentialTax.FeeFloorMismatch.selector));
    }

    /// Two live classes with equal words: the class is in the context, so nobody moves the payment to the other.
    function test_class_boundByCtx() public {
        TCall memory c = _ready("class2");
        TCall memory d = _copyOf(c);
        d.p.taxClass = 1;
        _refused(d, _sel(IZetherPoolVerifier.BadProof.selector));
        _pay(c); // control
        assertEq(_record(c).taxClass, 2);
    }

    /// Nothing of a seller's request on this route (ZPX-0008): the selector and the struct's members are the pinned ones.
    function test_noRequestSurface() public view {
        assertEq(IZetherPoolTax.mtxPoolPayWithTax.selector, bytes4(0x57443d4f));
        string memory ops = vm.readFile("../vectors/typed/typed_ops.json");
        assertTrue(vm.keyExistsJson(ops, ".ops.ZetherPoolPayWithTaxCtx.message.p.taxClass"), "control");
        assertFalse(vm.keyExistsJson(ops, ".ops.ZetherPoolPayWithTaxCtx.message.taxRequest"));
        assertFalse(vm.keyExistsJson(ops, ".ops.ZetherPoolPayWithTaxCtx.message.p.taxRequest"));
        assertFalse(vm.keyExistsJson(ops, ".ops.ZetherTaxRequest"));
    }

    /// The three pairs, by name.
    function test_equalParties_refused() public {
        TCall memory c = _ready("as_plain");
        _reaches(c); // control: three distinct accounts
        TCall memory d = _copyOf(c);
        d.p.payee = _id(taxU); // the default account sells: its tax account is itself
        _early(d, _sel(IRegulatedToken.TaxRecipientIsPayee.selector));
        d = _copyOf(c);
        d.p.feePayee = _id(bob);
        _early(d, abi.encodeWithSelector(IZetherToken.DuplicateRecipient.selector, bob.ua));
        d.p.feePayee = _id(taxU);
        _early(d, abi.encodeWithSelector(IZetherToken.DuplicateRecipient.selector, taxU.ua));
    }

    function test_unregisteredParty_refused() public {
        TCall memory c = _ready("as_plain");
        bytes32 ghost = keccak256("ghost");
        TCall memory d = _copyOf(c);
        d.p.payee = ghost;
        _early(d, abi.encodeWithSelector(IZetherToken.AccountNotRegistered.selector, ghost));
        d = _copyOf(c);
        d.p.feePayee = ghost;
        _early(d, abi.encodeWithSelector(IZetherToken.AccountNotRegistered.selector, ghost));
        _reaches(c); // control
    }

    function test_zeroPayee_refused() public {
        TCall memory c = _ready("t1");
        TCall memory d = _copyOf(c);
        d.p.payee = 0;
        _early(d, abi.encodeWithSelector(IZetherToken.AccountNotRegistered.selector, bytes32(0)));
        _pay(c); // control
    }

    /// Step 2 answers first; with the account's slot written to zero, step 3 does.
    function test_zeroTaxAccount_refused() public {
        TCall memory c = _ready("t1");
        TCall memory d = _copyOf(c);
        d.p.taxAccount = 0;
        _early(d, abi.encodeWithSelector(IConfidentialTax.TaxAccountMismatch.selector, _id(taxU), bytes32(0)));
        vm.record();
        IConfidentialTax(t10).confTaxAccount();
        (bytes32[] memory reads,) = vm.accesses(t10);
        bytes32 slot;
        for (uint256 i; i < reads.length; ++i) {
            if (vm.load(t10, reads[i]) == _id(taxU)) slot = reads[i];
        }
        assertTrue(slot != 0, "the default account's slot");
        vm.store(t10, slot, 0);
        _early(d, abi.encodeWithSelector(IZetherToken.AccountNotRegistered.selector, bytes32(0)));
        vm.store(t10, slot, _id(taxU));
        _pay(c); // control
    }

    function test_dWZero_refused() public {
        TCall memory c = _ready("t1");
        TCall memory d = _copyOf(c);
        delete d.credit.dW;
        _early(d, _sel(IZetherPool.BadCredit.selector));
        d = _copyOf(c);
        delete d.credit.cCpW;
        _early(d, _sel(IZetherPool.BadCredit.selector));
        _pay(c); // control
    }

    /// A field its form does not use is empty, 0 or `O`.
    function test_unusedField_refused() public {
        TCall memory c = _ready("t1");
        for (uint256 i; i < 9; ++i) {
            TCall memory d = _copyOf(c);
            if (i == 0) d.p.feeRateLo = 1;
            else if (i == 1) d.p.feeFloor = 1;
            else if (i == 2) d.p.kemVersionPayee = 1;
            else if (i == 3) d.p.kemVersionTax = 1;
            else if (i == 4) d.credit.relayFee.c = d.credit.net.c;
            else if (i == 5) d.credit.relayFee.cA = d.credit.net.cA;
            else if (i == 6) d.credit.relayFee.v = d.credit.net.v;
            else if (i == 7) d.sigma.relayFee.a2 = d.sigma.net.a2;
            else d.sigma.relayFee.zG = 1;
            _early(d, abi.encodeWithSelector(IZetherToken.BadPayload.selector, 0));
        }
        TCall memory m = _copyOf(c);
        m.splitMemo = new bytes(25);
        _early(m, abi.encodeWithSelector(IZetherToken.BadPayload.selector, 25));
        _pay(c); // control
    }

    /// PTX-0011's envelope refusals, for each role.
    function test_envelopes_refused() public {
        TCall memory c = _ready("t1_c_both");
        TCall memory d = _copyOf(c);
        d.p.payId = 0;
        _early(d, _sel(IZetherTaxToken.PayEnvelopeWithoutPayId.selector));
        d = _copyOf(c);
        d.envelopeTax = new bytes(1681);
        _early(d, abi.encodeWithSelector(IZetherTaxToken.PayEnvelopeLength.selector, uint8(1), 1681));
        d = _copyOf(c);
        d.envelopePayee = "";
        _early(d, abi.encodeWithSelector(IZetherToken.BadPayload.selector, 0)); // a version without an envelope
        _reaches(c);
        vm.clearMockedCalls();
        _early(c, abi.encodeWithSelector(IZetherTaxToken.PayEnvelopeNoKey.selector, _id(bob), uint64(3)));
        _kemRecords();
        // the tax account's record alone missing
        IUARegistry.KemKey memory k;
        bytes memory q = abi.encodeWithSelector(IUARegistry.paymentKemAt.selector, _id(taxU));
        vm.mockCall(address(reg), q, abi.encode(k, bytes32(0), ""));
        _early(c, abi.encodeWithSelector(IZetherTaxToken.PayEnvelopeNoKey.selector, _id(taxU), uint64(4)));
        vm.clearMockedCalls();
        _kemRecords();
        _pay(c); // control
    }

    /// `ua` frozen (0), denied (1), not eligible (2).
    function _bad(bytes32 ua, uint256 how) private {
        if (how == 0) return _freeze(t10, ua);
        bytes32[] memory one = new bytes32[](1);
        one[0] = ua;
        if (how == 1) {
            bytes32 w = _word(t10);
            vm.prank(issuer);
            return IRegulatedToken(t10).setDenied(one, true, w);
        }
        uint64[] memory fl = new uint64[](1);
        uint64[] memory vu = new uint64[](1);
        (fl[0], vu[0]) = (SANCTIONED, type(uint64).max);
        bytes32 u = EnvKit.regUidOf(address(creg));
        vm.prank(attester);
        creg.setCompliance(one, fl, vu, u);
    }

    function _badErr(bytes32 ua, uint256 how) private pure returns (bytes memory) {
        if (how == 0) return abi.encodeWithSelector(IRegulatedToken.FeeRecipientFrozen.selector, ua);
        if (how == 1) return abi.encodeWithSelector(IRegulatedToken.Denied.selector, ua);
        return abi.encodeWithSelector(IRegulatedToken.NotEligible.selector, ua, uint8(0));
    }

    /// The tax account and a hidden fee's payee take the fee-leg seat, before any verify; the payee is not read.
    function test_creditSeats() public {
        TCall memory c = _ready("as_plain");
        uint256 snap = vm.snapshotState();
        for (uint256 how; how < 3; ++how) {
            for (uint256 seat; seat < 2; ++seat) {
                bytes32 ua = seat == 0 ? _id(taxU) : _id(dave);
                _bad(ua, how);
                _refused(c, _badErr(ua, how));
                _early(c, _badErr(ua, how)); // before the proof
                vm.revertToState(snap);
            }
            _bad(_id(bob), how);
            _pay(c);
            _hold(t10, NET, 60, 5);
            vm.revertToState(snap);
        }
        _pay(c); // control: all three in good standing
    }

    function test_paused_refused() public {
        TCall memory c = _ready("t1");
        uint256 snap = vm.snapshotState();
        uint64 until = uint64(block.timestamp + 1 days);
        bytes32 w = _word(t10);
        vm.prank(issuer);
        IRegulatedToken(t10).pause(bytes32(uint256(1)), until, w);
        _refused(c, abi.encodeWithSelector(IRegulatedToken.TokenPaused.selector, until));
        vm.revertToState(snap);
        _pay(c); // control
    }

    /// The tax account's holder decrypts `T` from its credit; the payee's account changed between the proof and the landing.
    function test_taxToAccount() public {
        TCall memory c = _ready("t1");
        uint256 snap = vm.snapshotState();
        _map(t10, _id(bob), _id(carol));
        _refused(c, abi.encodeWithSelector(IConfidentialTax.TaxAccountMismatch.selector, _id(carol), _id(taxU)));
        vm.revertToState(snap);
        _pay(c);
        assertEq(_decrypt(abi.encode(c.credit.tax.c), abi.encode(c.credit.dW), taxU.x, 100), 60, "T");
    }

    /// One relayer is paid the public fee and the hidden one.
    function test_relayer_isFeePayee_lands() public {
        TCall memory c = _ready("relayer_is_fee_payee");
        assertEq(c.p.relayer, c.p.feePayee, "the fixture");
        _pay(c);
        _hold(t10, NET, 60, 5);
        assertEq(NormalZetherToken(t10).balanceOfUA(_id(dave)), 5 * SCALE, "the public fee");
    }

    function test_zeroTax_lands() public {
        _pay(_ready("zero_tax"));
        _hold(t10, NET, 0, 0);
    }

    /// A regulated token of either kind whose pool is off, everything else as `t10`: refused, nothing moved.
    function test_taxEntry_withoutPool_refused() public {
        for (uint8 kind = 10; kind < 12; ++kind) {
            TCall memory c = _ready("t1");
            c.t = _poolOff(kind);
            _refused(c, _sel(IZetherPool.PoolDisabled.selector));
        }
        _pay(_ready("t1")); // control
    }

    function _poolOff(uint8 kind) private returns (address) {
        IFactoryToken.TokenConfig memory k = _pcfg(kind, true, _zp(2));
        (k.lockedFeatures, k.admin, k.conf.auditorMode) = (0, bytes32(uint256(uint160(address(0x0A11)))), 1);
        k.features |= REG & ~uint256(1 << GovernanceBits.DENYLIST);
        (k.roles.issuer, k.roles.compliance) =
        (bytes32(uint256(uint160(issuer))), bytes32(uint256(uint160(compliance))));
        k.reg.termsHash = keccak256("terms");
        return _made(kind, k);
    }

    /// Kinds 2 and 3 do not declare the entry nor its views.
    function test_poolTaxSelector_absentOnKinds2_3() public {
        TCall memory c = _ready("t1");
        address[2] memory ts = [wtok[0], _wtoken(3, false)];
        for (uint256 i; i < 2; ++i) {
            assertTrue(_pool(ts[i]).poolOn(), "control: a pool token");
            (bool ok, bytes memory ret) = ts[i].call(_data(c));
            assertFalse(ok);
            assertEq(ret.length, 0, "no such entry");
            (ok, ret) = ts[i].call(abi.encodeCall(IZetherPoolTax.poolTaxedSpends, (0, 1)));
            assertFalse(ok);
            assertEq(ret.length, 0, "no such view");
        }
    }

    /// ZPX-0014: the entry reads no gas, no block limit and no width; the dearest row lands under a limit that holds it.
    function test_noGasCondition_inEntry() public {
        string memory src = vm.readFile("src/zether/pool/ZetherPoolTaxLib.sol");
        assertFalse(vm.contains(src, "gasleft()") || vm.contains(src, "gaslimit"), "no reading of gas or of a limit");
        TCall memory c = _ready("dear");
        (bool ok,) = c.t.call{gas: 60_000_000}(_data(c));
        assertTrue(ok);
    }

    // ------------------------------------------------------------------ P8: read from state

    /// After a payment with a hidden fee and both envelopes and one with neither, no log read: each reader reaches its objects
    /// by the ordered pages and the views of its own UA; the same after the class is changed and after it is retired.
    function test_reads_recoverWithoutEvents() public {
        TCall memory a = _ready("t1_c_both");
        _pay(a);
        TCall memory b = _ready("t1");
        _pay(b);
        for (uint256 i; i < 3; ++i) {
            _readAll(a, b);
            if (i == 0) _class(t10, 1, 1, 80_000, 0, false, 0);
            if (i == 1) _retire(t10, 1);
        }
    }

    function _readAll(TCall memory a, TCall memory b) private view {
        (ZetherPoolTypes.ZetherPoolSpendRecord[] memory s, uint64 n) = _pool(t10).poolSpends(0, 100);
        (ZetherPoolTypes.ZetherPoolTaxedSpend[] memory x, uint64 m) = _tx(t10).poolTaxedSpends(0, 100);
        assertEq(n, 2);
        assertEq(m, 2);
        for (uint256 i; i < 2; ++i) {
            TCall memory c = i == 0 ? a : b;
            ZetherPoolTypes.ZetherPoolTaxRecord memory t = x[i].tax;
            // the payer: its nullifier on the page, the change's leaf, `wMemo`, the split memo, the parties, the envelopes
            assertEq(s[i].nullifier, c.p.nullifier);
            assertEq(s[i].record.withdrawMemo, c.p.wMemo);
            assertEq(_pool(t10).poolLeaves(s[i].record.changeIndex, 1)[0], c.p.changeLeaf);
            assertEq(abi.encodePacked(t.splitMemo), c.splitMemo);
            assertEq(t.taxClass, 1, "the class id of the landing");
            assertEq(t.payId, c.p.payId);
            _readsTerms(t, c.p);
            assertEq(x[i].envelopes, _envelopeData(c));
            // the payee, the tax account's holder, the fee's payee: the leg under its own key
            _readsLeg(x[i].creditRecord, 0, bob, NET);
            _readsLeg(x[i].creditRecord, 1, taxU, 60);
            if (i == 0) _readsLeg(x[i].creditRecord, 2, dave, 5);
            // the auditor: a copy per leg, under the page's epoch key
            for (uint256 j; j < (i == 0 ? 3 : 2); ++j) {
                bytes memory cA = _slice(x[i].creditRecord, j * 640 + 384, 128);
                bytes memory dA = _slice(x[i].creditRecord, j * 640 + 512, 128);
                assertEq(_decrypt(cA, dA, X_AUD, NET), j == 0 ? NET : j == 1 ? 60 : 5, "the auditor's copy");
            }
            assertEq(x[i].auditorKey, ZetherKeys.pub(X_AUD, bls));
        }
    }

    /// The words of the landing, by the versions its record keeps, are the call's (PFS-0012).
    function _readsTerms(ZetherPoolTypes.ZetherPoolTaxRecord memory t, ZetherPoolTypes.ZetherPoolPayWithTax memory p)
        private
        view
    {
        (IConfidentialTax.TaxTerms memory w,) = IConfidentialTax(t10).confTaxClassAt(t.taxClass, t.termsVersion);
        assertEq(
            abi.encode(w.taxRateLo, w.taxFloor, w.taxRateHi, w.taxCap),
            abi.encode(p.taxRateLo, p.taxFloor, p.taxRateHi, p.taxCap),
            "the class's words"
        );
        (uint64 least,) = IConfidentialTax(t10).confMinAmtAt(t.minAmtVersion);
        (uint32 rate, uint64 floor,) = IConfidentialTax(t10).confFeeFloorsAt(t.feeFloorsVersion);
        assertEq(abi.encode(least, rate, floor), abi.encode(p.minAmt, p.feeRateLo, p.feeFloor), "the least amounts");
    }

    function _readsLeg(bytes memory rec, uint256 j, User memory u, uint256 v) private view {
        assertEq(_slice(rec, j * 640, 128), u.y, "its key");
        assertEq(_decrypt(_slice(rec, j * 640 + 128, 128), _slice(rec, j * 640 + 256, 128), u.x, NET), v, "its amount");
    }

    function _slice(bytes memory b, uint256 off, uint256 len) private pure returns (bytes memory o) {
        o = new bytes(len);
        for (uint256 i; i < len; ++i) {
            o[i] = b[off + i];
        }
    }

    /// One envelope of either role is stored in equal lengths: the record's flags tell which it is.
    function test_envelopes_toldByFlags() public {
        TCall memory a = _ready("t2_d_payee");
        _pay(a);
        TCall memory b = _ready("t3_c_tax");
        _pay(b);
        ZetherPoolTypes.ZetherPoolTaxedSpend memory x = _tx(t10).poolTaxed(a.p.nullifier);
        ZetherPoolTypes.ZetherPoolTaxedSpend memory y = _tx(t10).poolTaxed(b.p.nullifier);
        assertEq(x.envelopes.length, 1688);
        assertEq(y.envelopes.length, 1688, "equal lengths");
        assertTrue(x.tax.envelopePayee && !x.tax.envelopeTax && !y.tax.envelopePayee && y.tax.envelopeTax, "the flags");
        assertEq(x.envelopes, bytes.concat(a.envelopePayee, bytes8(uint64(3))));
        assertEq(y.envelopes, bytes.concat(b.envelopeTax, bytes8(uint64(4))));
    }

    /// The context of a landed payment from its records and its call's own words, after every setter; a word in force now in
    /// its place gives another digest.
    function test_pastCtx_rebuilt_afterEverySetter() public {
        TCall memory c = _ready("t1_c_both");
        bytes32 d = vm.parseJsonBytes32(vm.readFile(_path(TAXES)), _k(_indexOf("t1_c_both"), "digest"));
        assertEq(_rebuild(c), d, "before it lands");
        _pay(c);
        uint256 snap = vm.snapshotState();
        for (uint256 i; i < 5; ++i) {
            TCall memory now_ = _copyOf(c);
            if (i == 0) (now_.p.taxRateLo, now_.p.taxRateHi) = _nowClass();
            if (i == 1) now_.p.minAmt = _nowMin();
            if (i == 2) now_.p.feeFloor = _nowFloor();
            if (i == 3) now_.p.taxAccount = _nowAccount();
            if (i == 4) _auditorIs(t10, 0xB0D1E5, 1);
            assertEq(_rebuildLanded(c), d, "the landing's sources");
            if (i != 4) assertTrue(_rebuild(now_) != d, "the word in force now");
            else assertEq(_tx(t10).poolTaxed(c.p.nullifier).keyEpoch, 0, "the landing's epoch");
            vm.revertToState(snap);
        }
    }

    function _nowClass() private returns (uint32, uint32) {
        _class(t10, 1, 1, 80_000, 0, false, 0);
        IConfidentialTax.TaxTerms memory w = IConfidentialTax(t10).confTaxClass(1).terms;
        return (w.taxRateLo, w.taxRateHi);
    }

    function _nowMin() private returns (uint64 v) {
        _minAmt(t10, 7);
        (v,,,) = IConfidentialTax(t10).confMinAmt();
    }

    function _nowFloor() private returns (uint64 v) {
        _floors(t10, 0, 4);
        (, v,,,,) = IConfidentialTax(t10).confFeeFloors();
    }

    function _nowAccount() private returns (bytes32) {
        _map(t10, _id(bob), _id(carol));
        return IConfidentialTax(t10).taxAccountOf(_id(bob));
    }

    /// The digest over `c`'s words, no envelope read from the token.
    function _rebuild(TCall memory c) private view returns (bytes32) {
        (bytes32 sep,) = _separator(c.t);
        ZetherPoolTaxLib.CtxHashes memory h;
        h.env = keccak256(
            bytes.concat(
                bytes1(uint8(2)),
                _part(0, c.p.kemVersionPayee, c.envelopePayee),
                _part(1, c.p.kemVersionTax, c.envelopeTax)
            )
        );
        h.credit = keccak256(abi.encode(c.credit));
        h.memo = keccak256(c.splitMemo);
        return dh.digest(sep, c.p, h);
    }

    function _part(uint8 role, uint64 version, bytes memory e) private pure returns (bytes memory) {
        return bytes.concat(bytes1(role), e, bytes8(version));
    }

    /// The same with the class, the parties, `payId`, the memo and the envelopes read from the records.
    function _rebuildLanded(TCall memory c) private view returns (bytes32) {
        ZetherPoolTypes.ZetherPoolTaxedSpend memory s = _tx(c.t).poolTaxed(c.p.nullifier);
        TCall memory d = _copyOf(c);
        (d.p.taxClass, d.p.payee, d.p.taxAccount, d.p.feePayee) =
        (s.tax.taxClass, s.tax.payee, s.tax.taxAccount, s.tax.feePayee);
        (d.p.payId, d.splitMemo) = (s.tax.payId, abi.encodePacked(s.tax.splitMemo));
        (d.envelopePayee, d.envelopeTax) = (_slice(s.envelopes, 0, 1680), _slice(s.envelopes, 1688, 1680));
        d.p.kemVersionPayee = uint64(bytes8(_slice(s.envelopes, 1680, 8)));
        d.p.kemVersionTax = uint64(bytes8(_slice(s.envelopes, 3368, 8)));
        return _rebuild(d);
    }
}
