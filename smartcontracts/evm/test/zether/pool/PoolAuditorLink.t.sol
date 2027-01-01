// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {NormalZetherToken} from "../../../src/zether/NormalZetherToken.sol";
import {IZetherToken} from "../../../src/zether/IZetherToken.sol";
import {IZetherPool} from "../../../src/zether/pool/IZetherPool.sol";
import {poolGasOf, poolGasRowInUse, poolStandIns} from "../../gas/SdkGasConfZetherPool.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {ZetherPoolTypes} from "../../../src/zether/pool/ZetherPoolTypes.sol";
import {ZetherKeys} from "../helpers/ZetherKeys.sol";
import {PoolLinkBase} from "./harness/PoolLinkFixture.t.sol";

/// @notice zether-pool L2 Task 21 (anonymity contract spec ZAP-0013's link record, ZAP-0020 (6) and (8)): the auditor link
///         on the public-amount withdraw, on the rows of `link-entries.json` (the pool crate's proofs under key 1 of the
///         test string, each row's token and statement digest asserted first). An accepted linked withdraw with its record
///         read back from state; the link required on a linked token and forbidden, field by field, on an unlinked one;
///         a link made under a replaced key or epoch refused; the value-mismatch row and circuit 1's
///         `forgedCpOnPublicRow` refused by the Σ link; an opening PoK that does not hold. UNAUDITED.
contract PoolAuditorLinkTest is PoolLinkBase {
    uint256 constant R = ZetherPoolTypes.R;
    /// Row 0's whole call (`gasTotalUsed`; `PUBLIC`, a relayer fee, the link on), measured.
    /// ABS-0001 to ABS-0012 (the token's dispatch and auditor checks with the auditor list): 3,629,653 -> 3,629,675.
    /// The role-holder level's entries in the token's dispatch (CTR-GOV-0038): 3,629,675 -> 3,629,653.
    /// The second auditor's entries in the token's dispatch (SAU-0030), the row left behind then: 3,629,933 -> 3,629,955.
    uint256 constant GAS_LINKED = 3_629_955;

    string lrows;

    struct LRow {
        ZetherPoolTypes.ZetherPoolWithdraw w;
        ZetherPoolTypes.ZetherPoolDelivery delivery;
        ZetherPoolTypes.ZetherPoolAuditorLink link;
        bytes proof;
    }

    function setUp() public {
        _linkScenario();
        lrows = vm.readFile(_path(LINKS));
    }

    function _k(uint256 i, string memory f) internal pure returns (string memory) {
        return string.concat(".rows[", vm.toString(i), "].", f);
    }

    function _b(string memory j, uint256 i, string memory f) internal pure returns (bytes32) {
        return vm.parseJsonBytes32(j, _k(i, f));
    }

    function _n(string memory j, uint256 i, string memory f) internal pure returns (uint256) {
        return vm.parseJsonUint(j, _k(i, f));
    }

    function _pt(uint256 i, string memory f) internal view returns (IZetherToken.G1 memory) {
        return abi.decode(vm.parseJsonBytes(lrows, _k(i, f)), (IZetherToken.G1));
    }

    function _w(string memory j, uint256 i) internal pure returns (ZetherPoolTypes.ZetherPoolWithdraw memory w) {
        (w.chainUid, w.root, w.aspRoot, w.nullifier, w.changeLeaf) =
        (
            _b(j, i, "w.chainUid"),
            _b(j, i, "w.root"),
            _b(j, i, "w.aspRoot"),
            _b(j, i, "w.nullifier"),
            _b(j, i, "w.changeLeaf")
        );
        (w.leg, w.recipient, w.amount) =
        (uint8(_n(j, i, "w.leg")), _b(j, i, "w.recipient"), uint64(_n(j, i, "w.amount")));
        (w.relayer, w.fee, w.validUntilBlock) =
        (_b(j, i, "w.relayer"), uint64(_n(j, i, "w.fee")), uint64(_n(j, i, "w.validUntilBlock")));
    }

    /// Row `i` of `link-entries.json`: its token L, its name the case's, its `ctx` the library's with the link on.
    function _lrow(uint256 i) internal view returns (LRow memory r) {
        (string memory name,) = _lcase(i);
        assertEq(vm.parseJsonAddress(lrows, _k(i, "token")), ltok, "the row's token is L");
        assertEq(vm.parseJsonString(lrows, _k(i, "name")), name, "row order");
        r.w = _w(lrows, i);
        ZetherPoolTypes.ZetherPoolAuditorLink memory l;
        (l.cA, l.dA, l.cCp) = (_pt(i, "link.cA"), _pt(i, "link.dA"), _pt(i, "link.cCp"));
        (l.a1, l.a2, l.a3) = (_pt(i, "link.a1"), _pt(i, "link.a2"), _pt(i, "link.a3"));
        (l.zL, l.zT, l.zR0, l.zR1) =
        (_n(lrows, i, "link.zL"), _n(lrows, i, "link.zT"), _n(lrows, i, "link.zR0"), _n(lrows, i, "link.zR1"));
        l.pok.a = _pt(i, "link.pok.a");
        (l.pok.zV, l.pok.zR0, l.pok.zR1) =
        (_n(lrows, i, "link.pok.zV"), _n(lrows, i, "link.pok.zR0"), _n(lrows, i, "link.pok.zR1"));
        r.link = l;
        r.proof = vm.parseJsonBytes(lrows, _k(i, "proof"));
        (bytes32 sep,) = _separator(ltok);
        assertEq(
            uint256(th.withdrawCtx(sep, r.w, r.delivery, r.link, true)) % R,
            uint256(_b(lrows, i, "ctx")),
            "the row's ctx is the library's (ZAP-0019, the link's points in)"
        );
    }

    function _send(LRow memory r) internal {
        IZetherPool(ltok).mtxPoolWithdraw(r.w, r.delivery, r.link, r.proof);
    }

    function _expect(LRow memory r, bytes4 err) internal {
        vm.expectRevert(abi.encodeWithSelector(err));
        _send(r);
    }

    function _eq(IZetherToken.G1 memory a, IZetherToken.G1 memory b, string memory m) internal pure {
        assertEq(keccak256(abi.encode(a)), keccak256(abi.encode(b)), m);
    }

    // ------------------------------------------------------------------ accepted

    /// ZAP-0013, ZAP-0021: the linked withdraw lands; `auditorLinks[nf]` read back from state is the link's three
    /// statement points and the token's `auditorEpoch` (1: the key was replaced once before the rows were made).
    function test_acceptedLinkedWithdraw() public {
        LRow memory r = _lrow(0);
        uint256 before = NormalZetherToken(ltok).balanceOf(RCPT);
        _send(r);
        ZetherPoolTypes.ZetherPoolAuditorLinkRecord memory a = IZetherPool(ltok).poolAuditorLink(r.w.nullifier);
        _eq(a.cA, r.link.cA, "cA");
        _eq(a.dA, r.link.dA, "dA");
        _eq(a.cCp, r.link.cCp, "cCp");
        (uint32 epoch,,,,) = NormalZetherToken(ltok).auditorState();
        assertEq(epoch, 1, "the rows' epoch");
        assertEq(a.keyEpoch, epoch, "keyEpoch is the token's auditorEpoch");
        assertEq(IZetherPool(ltok).poolNullifier(r.w.nullifier).kind, ZetherPoolTypes.SPEND_WITHDRAW, "spent");
        assertEq(NormalZetherToken(ltok).balanceOf(RCPT) - before, 600 * SCALE, "paid");
        ZetherPoolTypes.ZetherPoolAuditorLinkRecord memory none = IZetherPool(ltok).poolAuditorLink(bytes32(uint256(1)));
        assertEq(none.keyEpoch, 0, "no record for an unspent nf");
        _eq(none.cA, IZetherToken.G1(0, 0, 0, 0), "no record for an unspent nf");
    }

    /// ABS-0009: a pool operation uses the shared auditor alone. With an auditor listed and assigned to the recipient, and
    /// the shared auditor assigned nowhere, the same linked withdraw lands under the shared key's epoch and reads no word of
    /// the list or of an assignment.
    function test_listAndAssignments_notRead() public {
        NormalZetherToken t = NormalZetherToken(ltok);
        LRow memory r = _lrow(0);
        bytes32 uid = r.w.chainUid;
        t.enrolAuditorKey(ZetherKeys.pub(0xB0D1E5, bls), _listPop(t, 0xB0D1E5), uid);
        bytes32 auditor = _uaOfKey(0xB0D1E5);
        t.setUaAuditor(r.w.recipient, auditor, uid);
        t.setUaAuditorGroup(r.w.recipient, 7, uid);
        t.setGroupAuditor(7, auditor, uid);
        vm.record();
        _send(r);
        (bytes32[] memory reads,) = vm.accesses(ltok);
        uint256 ns = 0xd1eef6cbeb7b383e0a92b3cb723053d5c39c76707d89da6b14ff91b83198ce00;
        bytes32[5] memory s = [
            keccak256(abi.encode(auditor, ns + 20)),
            keccak256(abi.encode(_uaOfKey(K1), ns + 20)),
            keccak256(abi.encode(r.w.recipient, ns + 21)),
            keccak256(abi.encode(r.w.recipient, ns + 22)),
            keccak256(abi.encode(uint256(7), ns + 23))
        ];
        for (uint256 i; i < reads.length; ++i) {
            for (uint256 j; j < 5; ++j) {
                assertTrue(reads[i] != s[j], "a list or assignment word read");
            }
        }
        (uint32 epoch,,,,) = t.auditorState();
        assertEq(IZetherPool(ltok).poolAuditorLink(r.w.nullifier).keyEpoch, epoch, "the shared auditor's epoch");
        (uint8 level, bytes32 a) = t.auditorOf(r.w.recipient);
        assertTrue(level == 2 && a == auditor, "the control: the assignment stands");
    }

    /// Row 0's whole call, measured (new pin).
    /// zether-pool L2 Task 32 (ZAP-0080's auditor-link row): the `PUBLIC` withdraw with the link (row 0, `circuitId` 1),
    /// regular and state apart (`poolGasRow`). It pays a native address: what a derived UA is more, the dearer payee, is measured beside it.
    function test_sdkGas_withdrawLinked() public {
        uint256[2][2] memory g;
        uint256 s = vm.snapshotState();
        for (uint256 i; i < 2; ++i) {
            LRow memory x = _lrow(0);
            if (i == 1) x.w.recipient = ZetherTypes.UA.unwrap(alice.ua);
            assertEq(NormalZetherToken(ltok).balanceOf(MetaTxLib.UA_POOL), 0, "the ledger's pool");
            poolStandIns(_set(SET_OK));
            _send(x);
            (g[i][0], g[i][1]) = poolGasOf(_data(x));
            vm.clearMockedCalls();
            vm.revertToState(s);
        }
        LRow memory r = _lrow(0);
        _send(r);
        poolGasRowInUse("zether_mtxPoolWithdraw_fresh_link_public", _data(r), [g[1][0] - g[0][0], g[1][1] - g[0][1]]);
    }

    function _data(LRow memory r) internal pure returns (bytes memory) {
        return abi.encodeCall(IZetherPool.mtxPoolWithdraw, (r.w, r.delivery, r.link, r.proof));
    }

    function test_gasPin() public {
        LRow memory r = _lrow(0);
        _send(r);
        Vm.Gas memory g = vm.lastCallGas();
        emit log_named_uint("mtxPoolWithdraw transaction gas, link on (row 0)", g.gasTotalUsed);
        assertEq(g.gasTotalUsed, GAS_LINKED, "linked withdraw gas pin");
    }

    // ------------------------------------------------------------------ ZAP-0020 (6)

    /// A linked token takes no withdraw without its link (the all-zero form): `AuditorLinkRequired`, before the verify.
    function test_check6_AuditorLinkRequired() public {
        LRow memory r = _lrow(0);
        ZetherPoolTypes.ZetherPoolAuditorLink memory none;
        r.link = none;
        _expect(r, IZetherPool.AuditorLinkRequired.selector);
    }

    /// An unlinked token (W0 of the withdraw scenario) refuses a link with any one field non-zero, each in turn:
    /// `AuditorLinkForbidden`; the all-zero form is its row's accepted shape (`PoolWithdraw.t.sol`).
    function test_check6_AuditorLinkForbidden_eachField() public {
        string memory j = vm.readFile(_path(WITHDRAWS));
        ZetherPoolTypes.ZetherPoolWithdraw memory w = _w(j, 0);
        bytes memory proof = vm.parseJsonBytes(j, _k(0, "proof"));
        ZetherPoolTypes.ZetherPoolDelivery memory d;
        for (uint256 f; f < 14; ++f) {
            ZetherPoolTypes.ZetherPoolAuditorLink memory l;
            IZetherToken.G1 memory p = IZetherToken.G1(0, 0, 0, bytes32(uint256(1)));
            if (f == 0) l.cA = p;
            if (f == 1) l.dA = p;
            if (f == 2) l.cCp = p;
            if (f == 3) l.a1 = p;
            if (f == 4) l.a2 = p;
            if (f == 5) l.a3 = p;
            if (f == 6) l.zL = 1;
            if (f == 7) l.zT = 1;
            if (f == 8) l.zR0 = 1;
            if (f == 9) l.zR1 = 1;
            if (f == 10) l.pok.a = p;
            if (f == 11) l.pok.zV = 1;
            if (f == 12) l.pok.zR0 = 1;
            if (f == 13) l.pok.zR1 = 1;
            vm.expectRevert(IZetherPool.AuditorLinkForbidden.selector);
            IZetherPool(wtok[0]).mtxPoolWithdraw(w, d, l, proof);
        }
    }

    // ------------------------------------------------------------------ ZAP-0020 (8)

    /// ZAP-0013, CTR-ZTH-0095: a link proves under the token's current auditor key and epoch only. After the key is
    /// replaced (`[K2]G`, epoch 2) row 0 is `BadAuditorLink`; after the rows' key comes back (`[K1]G`, epoch 3) it still
    /// is: the epoch is in the link's transcript, not the key alone.
    function test_linkUnderCurrentKeyOnly() public {
        LRow memory r = _lrow(0);
        _rotate(0xC0FFEE, 2);
        _expect(r, IZetherPool.BadAuditorLink.selector);
        _rotate(K1, 3);
        _expect(r, IZetherPool.BadAuditorLink.selector);
    }

    /// `cp_value_mismatch_auditor`: the link encrypts another value than `cCp` commits (the proof and the PoK hold):
    /// `BadAuditorLink` alone, the reference verifier's refusal too.
    function test_valueMismatch_BadAuditorLink() public {
        LRow memory r = _lrow(1);
        assertEq(vm.parseJsonString(lrows, _k(1, "refusedBy")), "BadAuditorLink", "the reference verifier's refusal");
        _expect(r, IZetherPool.BadAuditorLink.selector);
    }

    /// Circuit 1's `forgedCpOnPublicRow` (Codex L0 round-2 X-3): the standalone verifier accepts its proof (Task 8), the
    /// entry refuses it with the vector's first refusal, `BadAuditorLink` (the commitment equation fails before the PoK).
    function test_cpOnPublicRow_refusedByEntry() public {
        LRow memory r = _lrow(2);
        assertEq(vm.parseJsonString(lrows, _k(2, "refusedBy")), "BadAuditorLink", "the reference verifier's refusal");
        _expect(r, IZetherPool.BadAuditorLink.selector);
    }

    /// ZAP-0067: a valid link whose opening PoK of `link.cCp` does not hold (`pok.zV + 1`): `BadOpeningPok`, checked in
    /// the same call after the Σ link.
    function test_linkPok_BadOpeningPok() public {
        LRow memory r = _lrow(0);
        r.link.pok.zV = addmod(r.link.pok.zV, 1, R);
        _expect(r, IZetherPool.BadOpeningPok.selector);
    }
}
