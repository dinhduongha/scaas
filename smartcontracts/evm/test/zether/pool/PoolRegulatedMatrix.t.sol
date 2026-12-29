// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IGovernance} from "../../../src/governance/IGovernance.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {IRegulatedToken} from "../../../src/regulated/IRegulatedToken.sol";
import {ZetherPoolLib} from "../../../src/zether/pool/ZetherPoolLib.sol";
import {IZetherPool} from "../../../src/zether/pool/IZetherPool.sol";
import {ZetherPoolTypes} from "../../../src/zether/pool/ZetherPoolTypes.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {PoolExcludeBase} from "./harness/PoolExcludeFixture.t.sol";
import {PoolRagequitBase} from "./harness/PoolRagequitFixture.t.sol";

/// @notice zether-pool L2 Task 27 (anonymity contract spec ZAP-0025, ZAP-0045, ZAP-0047; controller call 33): the regulated
///         matrix, kind × `PAUSE` × `FREEZE` × lists × entry, each cell from one snapshot with its expected error or
///         success. Kind 10 (W2, `PAUSE`, `FREEZE`, the deny list; X for the exclusion): the public deposit, the withdraw
///         on both legs, the ragequit, the exclusion, under no control, `PAUSE`, a frozen or denied depositor, a frozen or
///         denied recipient. Deposits and withdraws stop under `PAUSE`, the ragequit and the exclusion stay open; the
///         depositor's freeze and deny refuse the deposit only; a `PUBLIC` recipient denied is refused, frozen credited,
///         the `ZETHER` leg unchecked. Kind 2 (W0) has neither `PAUSE` nor `FREEZE` (the calls refused) and every entry
///         open; kind 10 without `FREEZE` (Y) refuses `freeze` and the exclusion (`FeatureNotSet`). The rows:
///         `withdraw-entries.json`, `ragequit-entries.json`, `exclude-*` (Tasks 19, 20, 24). UNAUDITED.
contract PoolRegulatedMatrixTest is PoolExcludeBase, PoolRagequitBase {
    bytes32 constant REF = bytes32(uint256(0x5EF));
    uint8 constant N_STATES = 6;
    uint8 constant N_ENTRIES = 5;
    string constant STATE_NAMES = "clear,paused,depositorFrozen,depositorDenied,recipientFrozen,recipientDenied";
    string constant ENTRY_NAMES = "depositPublic,withdrawPublic,withdrawZether,ragequit,exclude";

    string wdRows;
    string rqAll;
    uint64 until;

    function setUp() public {
        _excludeScenario();
        wdRows = vm.readFile(_path(WITHDRAWS));
        rqAll = vm.readFile(_path(RAGEQUITS));
        until = uint64(block.timestamp + 1 days);
    }

    // ------------------------------------------------------------------ the entries, by the rows of Tasks 19, 20, 24

    /// Withdraw row `i` of `withdraw-entries.json` (its case's payees; no link).
    function wd(uint256 i) external {
        Case memory c = _case(i);
        string memory p = string.concat(".rows[", vm.toString(i), "].");
        assertEq(vm.parseJsonAddress(wdRows, string.concat(p, "token")), wtok[c.tokenIx], "the row's token");
        ZetherPoolTypes.ZetherPoolWithdraw memory w;
        w.chainUid = vm.parseJsonBytes32(wdRows, string.concat(p, "w.chainUid"));
        w.root = vm.parseJsonBytes32(wdRows, string.concat(p, "w.root"));
        w.aspRoot = vm.parseJsonBytes32(wdRows, string.concat(p, "w.aspRoot"));
        w.nullifier = vm.parseJsonBytes32(wdRows, string.concat(p, "w.nullifier"));
        w.changeLeaf = vm.parseJsonBytes32(wdRows, string.concat(p, "w.changeLeaf"));
        (w.leg, w.recipient, w.amount, w.relayer, w.fee, w.validUntilBlock) =
        (c.leg, c.recipient, c.amount, c.relayer, c.fee, VUB);
        ZetherPoolTypes.ZetherPoolAuditorLink memory link;
        IZetherPool(wtok[c.tokenIx])
            .mtxPoolWithdraw(w, _delivery(c.delivery), link, vm.parseJsonBytes(wdRows, string.concat(p, "proof")));
    }

    /// Ragequit row `i` of `ragequit-entries.json`, signed by the native depositor.
    function rq(uint256 i) external {
        RqCase memory c = _rq(i);
        address t = wtok[c.tokenIx];
        string memory p = string.concat(".rows[", vm.toString(i), "].");
        bytes32 label = vm.parseJsonBytes32(rqAll, string.concat(p, "label"));
        bytes32 nf = vm.parseJsonBytes32(rqAll, string.concat(p, "nullifier"));
        bytes memory proof = vm.parseJsonBytes(rqAll, string.concat(p, "proof"));
        IUARegistry.UASig memory auth = _native(_rqSigned(t, c, label, nf, proof));
        IZetherPool(t).mtxPoolRagequit(label, c.leafIndex, c.amount, nf, VUB, proof, auth);
    }

    /// The native depositor's signature over `signed`.
    function _native(bytes32 signed) internal view returns (IUARegistry.UASig memory auth) {
        (uint8 v, bytes32 r, bytes32 s) =
            vm.sign(DK, reg.uaAuthDigest(dep, ZetherPoolTypes.PURPOSE_ZETHER_POOL, signed));
        auth.signature = abi.encodePacked(r, s, v);
    }

    function _rqSigned(address t, RqCase memory c, bytes32 label, bytes32 nf, bytes memory proof)
        internal
        view
        returns (bytes32)
    {
        (bytes32 sep, bytes32 uid) = _separator(t);
        (bytes32 sh,) = th.ragequitStatement(ZetherPoolLib.Typed(sep, uid), label, c.leafIndex, c.amount, nf, VUB);
        return th.ragequitSigned(sep, sh, proof);
    }

    /// The issuer (bit 5) excludes label `nonce` of token `t`.
    function ex(address t, uint64 nonce) external {
        (bytes32[32] memory s,) = _tree(_leavesOf(t, 100), nonce);
        bytes32 label = _labelOf(t, nonce);
        bytes32 word = EnvKit.codeUidOf(t);
        vm.prank(issuer);
        IZetherPool(t).poolExclude(label, REF, s, word);
    }

    function dp(address t, uint256 rho) external {
        _deposit(t, rho);
    }

    /// Entry `e` on kind 10: 0 a public deposit on W2, 1 W2's `PUBLIC` withdraw (row 6), 2 its `ZETHER` withdraw (row 7),
    /// 3 W2's ragequit (row 4), 4 the exclusion of X's label 0.
    function _entry(uint8 e) internal returns (bool ok, bytes memory ret) {
        if (e == 0) return address(this).call(abi.encodeCall(this.dp, (wtok[2], 0x9F)));
        if (e == 1) return address(this).call(abi.encodeCall(this.wd, (6)));
        if (e == 2) return address(this).call(abi.encodeCall(this.wd, (7)));
        if (e == 3) return address(this).call(abi.encodeCall(this.rq, (4)));
        return address(this).call(abi.encodeCall(this.ex, (xtok, 0)));
    }

    // ------------------------------------------------------------------ the controls

    function _one(bytes32 a) internal pure returns (bytes32[] memory l) {
        l = new bytes32[](1);
        l[0] = a;
    }

    /// State `s` on W2 (and X for `PAUSE`): 0 none, 1 `PAUSE`, 2 the depositor frozen, 3 denied, 4 both recipients
    /// (`RCPT_REG`, alice) frozen, 5 denied.
    function _state(uint8 s) internal {
        address t = wtok[2];
        bytes32 uid = EnvKit.codeUidOf(t);
        bytes32 rp = MetaTxLib.pad(RCPT_REG);
        bytes32 az = _case(7).recipient;
        vm.startPrank(issuer);
        if (s == 1) {
            IRegulatedToken(t).pause(REF, until, uid);
            IRegulatedToken(xtok).pause(REF, until, EnvKit.codeUidOf(xtok));
        }
        if (s == 2) IRegulatedToken(t).freeze(dep, REF, 0, uid);
        if (s == 3) IRegulatedToken(t).setDenied(_one(dep), true, uid);
        if (s == 4) {
            IRegulatedToken(t).freeze(rp, REF, 0, uid);
            IRegulatedToken(t).freeze(az, REF, 0, uid);
        }
        if (s == 5) {
            IRegulatedToken(t).setDenied(_one(rp), true, uid);
            IRegulatedToken(t).setDenied(_one(az), true, uid);
        }
        vm.stopPrank();
    }

    /// The cell's expected revert data; empty: accepted.
    function _want(uint8 s, uint8 e) internal view returns (bytes memory) {
        if (s == 1 && e <= 2) return abi.encodeWithSelector(IRegulatedToken.TokenPaused.selector, until);
        if (s == 2 && e == 0) return abi.encodeWithSelector(IRegulatedToken.Frozen.selector, dep);
        if (s == 3 && e == 0) return abi.encodeWithSelector(IRegulatedToken.Denied.selector, dep);
        if (s == 5 && e == 1) return abi.encodeWithSelector(IRegulatedToken.Denied.selector, MetaTxLib.pad(RCPT_REG));
        return "";
    }

    function _cell(string memory s, string memory e) internal pure returns (string memory) {
        return string.concat(s, " x ", e);
    }

    /// Kind 10: every cell of states × entries, each from the scenario's state.
    function test_kind10Matrix() public {
        string[] memory sn = vm.split(STATE_NAMES, ",");
        string[] memory en = vm.split(ENTRY_NAMES, ",");
        for (uint8 s; s < N_STATES; ++s) {
            for (uint8 e; e < N_ENTRIES; ++e) {
                uint256 snap = vm.snapshotState();
                _state(s);
                bytes memory want = _want(s, e);
                (bool ok, bytes memory ret) = _entry(e);
                if (want.length == 0) {
                    assertTrue(ok, string.concat(_cell(sn[s], en[e]), ": accepted"));
                } else {
                    assertFalse(ok, string.concat(_cell(sn[s], en[e]), ": refused"));
                    assertEq(ret, want, _cell(sn[s], en[e]));
                }
                vm.revertToState(snap);
            }
        }
    }

    /// Kind 2 has neither `PAUSE` nor `FREEZE`: both calls refused (no such entry), and the deposit, both withdraw legs
    /// (rows 0, 1) and the ragequit (row 0) accepted.
    function test_kind2_noPauseNoFreeze() public {
        address t = wtok[0];
        bytes32 uid = EnvKit.codeUidOf(t);
        vm.startPrank(issuer);
        vm.expectRevert();
        IRegulatedToken(t).pause(REF, until, uid);
        vm.expectRevert();
        IRegulatedToken(t).freeze(dep, REF, 0, uid);
        vm.stopPrank();
        bytes[4] memory calls = [
            abi.encodeCall(this.dp, (t, 0x9E)),
            abi.encodeCall(this.wd, (0)),
            abi.encodeCall(this.wd, (1)),
            abi.encodeCall(this.rq, (0))
        ];
        for (uint256 i; i < 4; ++i) {
            uint256 snap = vm.snapshotState();
            (bool ok,) = address(this).call(calls[i]);
            assertTrue(ok, vm.toString(i));
            vm.revertToState(snap);
        }
    }

    /// Kind 10 without `FREEZE` (Y): `freeze` and the exclusion refused `FeatureNotSet(5)`; `PAUSE` still stops its
    /// deposit and leaves nothing else.
    function test_kind10_noFreeze() public {
        bytes32 uid = EnvKit.codeUidOf(ytok);
        bytes memory noFreeze = abi.encodeWithSelector(IGovernance.FeatureNotSet.selector, GovernanceBits.FREEZE);
        vm.prank(issuer);
        vm.expectRevert(noFreeze);
        IRegulatedToken(ytok).freeze(dep, REF, 0, uid);
        (bool ok, bytes memory ret) = address(this).call(abi.encodeCall(this.ex, (ytok, 0)));
        assertFalse(ok);
        assertEq(ret, noFreeze, "the exclusion");
        vm.prank(issuer);
        IRegulatedToken(ytok).pause(REF, until, uid);
        (ok, ret) = address(this).call(abi.encodeCall(this.dp, (ytok, 0x9D)));
        assertFalse(ok);
        assertEq(ret, abi.encodeWithSelector(IRegulatedToken.TokenPaused.selector, until), "paused deposit");
    }
}
