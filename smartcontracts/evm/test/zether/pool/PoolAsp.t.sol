// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../../src/ua/UAKinds.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {ZetherPoolLib} from "../../../src/zether/pool/ZetherPoolLib.sol";
import {IZetherPool} from "../../../src/zether/pool/IZetherPool.sol";
import {poolGasRow} from "../../gas/SdkGasConfZetherPool.sol";
import {IZetherPoolVerifier} from "../../../src/zether/pool/IZetherPoolVerifier.sol";
import {ZetherPoolTypes} from "../../../src/zether/pool/ZetherPoolTypes.sol";
import {ZetherKeys} from "../helpers/ZetherKeys.sol";
import {PoolAspBase} from "./harness/PoolAspFixture.t.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {IMetaTx} from "../../../src/metatx/IMetaTx.sol";
import {WrappedToken} from "../../../src/metatx/WrappedToken.sol";
import {HookLeg} from "../ZetherWrapped.t.sol";

/// @notice zether-pool L2 Task 23 (anonymity contract spec §5.6, ZAP-0026, ZAP-0012's ASP ring, ZAP-0044's `NAMED_ASP`):
///         `mtxPoolSetAspRoot` signed by the pool's `aspUA` (bob), each check of ZAP-0026, the ring read back by
///         `poolAspRoots`; the withdraw of `asp-entries.json`'s row (key 2, the note's label in the ASP tree) against a
///         posted root, refused once 30 newer roots pushed it out, refused against a root without the label (`BadProof`);
///         a slot never written never known; under `ALL` a non-zero `aspRoot` `AspRootForbidden`; the hidden withdraw
///         checks the same window. UNAUDITED.
contract PoolAspTest is PoolAspBase {
    uint256 constant R = ZetherPoolTypes.R;
    /// The first post's whole call (`gasTotalUsed`; bob's Zether Schnorr signature), measured. §10's estimate beside it:
    /// ≈ 0.05 M + the signature regular, ≈ 0.1 M state for the first ring slot, ≈ 0.15 M + the signature.
    // 124,404 -> 124,382 (the registry's dispatch with CTR-UA-0078's views); 124,382 -> 124,005
    // (`UAKinds.name()` compares the derived kinds first)
    uint256 constant GAS_ASP_ROOT = 124_005;
    /// a root of an ASP tree without the note's label
    bytes32 constant OTHER_ROOT = bytes32(uint256(0xA5A5));

    string rows;

    function setUp() public {
        _aspScenario();
        rows = vm.readFile(_path(ASPS));
    }

    // ------------------------------------------------------------------ helpers

    function _sig(uint256 x, bytes32 root, uint64 seq, uint64 vub) internal view returns (IUARegistry.UASig memory s) {
        s = _sigOn(atok, x, root, seq, vub);
    }

    function _sigOn(address t, uint256 x, bytes32 root, uint64 seq, uint64 vub)
        internal
        view
        returns (IUARegistry.UASig memory s)
    {
        (bytes32 sep, bytes32 uid) = _separator(t);
        bytes32 d = th.aspRoot(ZetherPoolLib.Typed(sep, uid), root, seq, vub);
        s.signature = ZetherKeys.schnorr(x, reg.uaMessage(_zkind(), UAKinds.PURPOSE_ZETHER_POOL, d), bls);
    }

    function _post(bytes32 root) internal {
        (, uint64 seq) = IZetherPool(atok).poolAspRoots();
        IZetherPool(atok).mtxPoolSetAspRoot(root, seq + 1, VUB, _sig(bob.x, root, seq + 1, VUB));
    }

    function _postExpect(bytes32 root, uint64 seq, uint64 vub, uint256 x, bytes memory err) internal {
        IUARegistry.UASig memory s = _sig(x, root, seq, vub);
        vm.expectRevert(err);
        IZetherPool(atok).mtxPoolSetAspRoot(root, seq, vub, s);
    }

    function _w() internal view returns (ZetherPoolTypes.ZetherPoolWithdraw memory w) {
        assertEq(vm.parseJsonAddress(rows, ".rows[0].token"), atok, "the row's token is this scenario's");
        w.chainUid = vm.parseJsonBytes32(rows, ".rows[0].w.chainUid");
        w.root = vm.parseJsonBytes32(rows, ".rows[0].w.root");
        w.aspRoot = vm.parseJsonBytes32(rows, ".rows[0].w.aspRoot");
        w.nullifier = vm.parseJsonBytes32(rows, ".rows[0].w.nullifier");
        w.changeLeaf = vm.parseJsonBytes32(rows, ".rows[0].w.changeLeaf");
        w.leg = uint8(vm.parseJsonUint(rows, ".rows[0].w.leg"));
        w.recipient = vm.parseJsonBytes32(rows, ".rows[0].w.recipient");
        w.amount = uint64(vm.parseJsonUint(rows, ".rows[0].w.amount"));
        w.relayer = vm.parseJsonBytes32(rows, ".rows[0].w.relayer");
        w.fee = uint64(vm.parseJsonUint(rows, ".rows[0].w.fee"));
        w.validUntilBlock = uint64(vm.parseJsonUint(rows, ".rows[0].w.validUntilBlock"));
        assertEq(w.recipient, MetaTxLib.pad(RCPT));
        assertEq(w.amount, 600);
    }

    function _withdraw(ZetherPoolTypes.ZetherPoolWithdraw memory w) internal {
        ZetherPoolTypes.ZetherPoolDelivery memory none;
        ZetherPoolTypes.ZetherPoolAuditorLink memory nolink;
        IZetherPool(atok).mtxPoolWithdraw(w, none, nolink, vm.parseJsonBytes(rows, ".rows[0].proof"));
    }

    function _withdrawExpect(ZetherPoolTypes.ZetherPoolWithdraw memory w, bytes memory err) internal {
        ZetherPoolTypes.ZetherPoolDelivery memory none;
        ZetherPoolTypes.ZetherPoolAuditorLink memory nolink;
        bytes memory proof = vm.parseJsonBytes(rows, ".rows[0].proof");
        vm.expectRevert(err);
        IZetherPool(atok).mtxPoolWithdraw(w, none, nolink, proof);
    }

    function _sel(bytes4 s) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(s);
    }

    function _spent(bytes32 nf) internal view returns (bool) {
        return IZetherPool(atok).poolNullifier(nf).kind != 0;
    }

    // ------------------------------------------------------------------ the entry

    /// A root posted by `aspUA` is in the ring at slot 0, `aspSeq` 1, `PoolAspRoot(root, 1)`; a second at slot 1.
    function test_rootPostedAndReadBack() public {
        (bytes32[30] memory ring, uint64 seq) = IZetherPool(atok).poolAspRoots();
        assertEq(seq, 0);
        assertEq(ring[0], 0);
        vm.recordLogs();
        _post(bytes32(uint256(0x11)));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        assertEq(logs[0].emitter, atok);
        assertEq(logs[0].topics[0], IZetherPool.PoolAspRoot.selector);
        assertEq(logs[0].data, abi.encode(bytes32(uint256(0x11)), uint64(1)));
        _post(bytes32(uint256(0x22)));
        (ring, seq) = IZetherPool(atok).poolAspRoots();
        assertEq(seq, 2);
        assertEq(ring[0], bytes32(uint256(0x11)));
        assertEq(ring[1], bytes32(uint256(0x22)));
        assertEq(ring[2], 0);
    }

    /// zether-pool L2 Task 32 (ZAP-0080's ASP-root row): the first post (the first ring slot) and the next, bob's
    /// Zether Schnorr signature, regular and state apart (`poolGasRow`).
    function test_sdkGas_aspRoot() public {
        _gasRow("zether_mtxPoolSetAspRoot_fresh_first", bytes32(uint256(0x11)));
        _gasRow("zether_mtxPoolSetAspRoot_fresh_next", bytes32(uint256(0x12)));
    }

    function _gasRow(string memory key, bytes32 root) internal {
        (, uint64 seq) = IZetherPool(atok).poolAspRoots();
        IUARegistry.UASig memory a = _sig(bob.x, root, seq + 1, VUB);
        IZetherPool(atok).mtxPoolSetAspRoot(root, seq + 1, VUB, a);
        poolGasRow(key, abi.encodeCall(IZetherPool.mtxPoolSetAspRoot, (root, seq + 1, VUB, a)));
    }

    function test_gasPin() public {
        _post(bytes32(uint256(0x11)));
        Vm.Gas memory g = vm.lastCallGas();
        emit log_named_uint("mtxPoolSetAspRoot transaction gas (the first post)", g.gasTotalUsed);
        assertEq(g.gasTotalUsed, GAS_ASP_ROOT, "ASP root gas pin");
    }

    /// ZAP-0026's checks, each against an otherwise good post, in order: expired (`Expired`), a pool not `NAMED_ASP`
    /// (`PoolFieldForMode`), `seq` not `aspSeq + 1` (`AspSeq`: 0, 2; after one post 1 again), a zero root and one at
    /// `r` (`NotAField`), another signer (`UAUnauthorized(aspUA)`); the good post accepted (the control).
    function test_setAspRootChecks() public {
        bytes32 root = bytes32(uint256(0x11));
        vm.roll(VUB + 1);
        _postExpect(root, 1, VUB, bob.x, abi.encodeWithSelector(IZetherPool.Expired.selector, uint256(VUB)));
        vm.roll(1);
        IUARegistry.UASig memory s = _sig(bob.x, root, 1, VUB);
        vm.expectRevert(_sel(IZetherPool.PoolFieldForMode.selector));
        IZetherPool(wtok[0]).mtxPoolSetAspRoot(root, 1, VUB, s);
        _postExpect(root, 0, VUB, bob.x, _sel(IZetherPool.AspSeq.selector));
        _postExpect(root, 2, VUB, bob.x, _sel(IZetherPool.AspSeq.selector));
        _postExpect(0, 1, VUB, bob.x, _sel(IZetherPool.NotAField.selector));
        _postExpect(bytes32(R), 1, VUB, bob.x, _sel(IZetherPool.NotAField.selector));
        _postExpect(root, 1, VUB, carol.x, abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, aspUA));
        _post(root);
        _postExpect(root, 1, VUB, bob.x, _sel(IZetherPool.AspSeq.selector));
        (, uint64 seq) = IZetherPool(atok).poolAspRoots();
        assertEq(seq, 1);
    }

    /// Review S-1 (contract spec §5: every entry is `nonReentrant`): a kind-3 `NAMED_ASP` token whose leg calls
    /// `mtxPoolSetAspRoot` with `aspUA`'s valid update from inside `wrap` is refused `Reentrancy`, the ring unchanged;
    /// the same update sent on its own is accepted (the control).
    function test_setAspRootReentryRefused() public {
        HookLeg hook = new HookLeg();
        leg = hook;
        IFactoryToken.ZetherPoolConfig memory z = _zp(1);
        (z.associationMode, z.aspUA) = (2, aspUA);
        address t = _wtokenWith(3, z);
        bytes32 root = bytes32(uint256(0x11));
        IUARegistry.UASig memory s = _sigOn(t, bob.x, root, 1, VUB);
        hook.mint(address(this), SCALE);
        hook.approve(t, SCALE);
        hook.arm(t, abi.encodeCall(IZetherPool.mtxPoolSetAspRoot, (root, 1, VUB, s)));
        vm.expectRevert(IMetaTx.Reentrancy.selector);
        WrappedToken(payable(t)).wrap(address(hook), SCALE);
        (bytes32[30] memory ring, uint64 seq) = IZetherPool(t).poolAspRoots();
        assertEq(seq, 0, "nothing pushed");
        assertEq(ring[0], 0);
        hook.arm(address(0), "");
        IZetherPool(t).mtxPoolSetAspRoot(root, 1, VUB, s);
        (ring, seq) = IZetherPool(t).poolAspRoots();
        assertEq(seq, 1, "the same update on its own");
        assertEq(ring[0], root);
    }

    // ------------------------------------------------------------------ the withdraw under NAMED_ASP

    /// The row's root posted: the withdraw is accepted, the nullifier spent; nothing posted: `UnknownAspRoot`.
    function test_withdrawAgainstAspRoot() public {
        ZetherPoolTypes.ZetherPoolWithdraw memory w = _w();
        _withdrawExpect(w, _sel(IZetherPool.UnknownAspRoot.selector));
        _post(w.aspRoot);
        _withdraw(w);
        assertTrue(_spent(w.nullifier), "spent");
    }

    /// The row's root and 29 newer: still accepted; one more (30 newer) pushes it out: `UnknownAspRoot`.
    function test_rootLeavesWindowAfterThirty() public {
        ZetherPoolTypes.ZetherPoolWithdraw memory w = _w();
        _post(w.aspRoot);
        for (uint256 i; i < 29; ++i) {
            _post(bytes32(0x100 + i));
        }
        uint256 snap = vm.snapshotState();
        _withdraw(w);
        vm.revertToState(snap);
        _post(bytes32(uint256(0x200)));
        (bytes32[30] memory ring, uint64 seq) = IZetherPool(atok).poolAspRoots();
        assertEq(seq, 31);
        assertEq(ring[0], bytes32(uint256(0x200)), "the 31st in slot 0");
        _withdrawExpect(w, _sel(IZetherPool.UnknownAspRoot.selector));
    }

    /// A posted root whose tree omits the label: the row's proof against it is `BadProof` (the root a public input).
    function test_rootWithoutLabelRefused() public {
        ZetherPoolTypes.ZetherPoolWithdraw memory w = _w();
        _post(w.aspRoot);
        _post(OTHER_ROOT);
        w.aspRoot = OTHER_ROOT;
        _withdrawExpect(w, _sel(IZetherPoolVerifier.BadProof.selector));
    }

    /// One root posted: the 29 slots never written hold 0, and `aspRoot = 0` is `UnknownAspRoot`, never a match.
    function test_unwrittenSlotNeverKnown() public {
        ZetherPoolTypes.ZetherPoolWithdraw memory w = _w();
        _post(w.aspRoot);
        (bytes32[30] memory ring,) = IZetherPool(atok).poolAspRoots();
        assertEq(ring[1], 0);
        w.aspRoot = 0;
        _withdrawExpect(w, _sel(IZetherPool.UnknownAspRoot.selector));
    }

    /// Under `ALL` (W0) a non-zero `aspRoot` is `AspRootForbidden`, ahead of the nullifier and the proof.
    function test_allModeForbidsAspRoot() public {
        ZetherPoolTypes.ZetherPoolWithdraw memory w = _w();
        (, bytes32 uid) = _separator(wtok[0]);
        (bytes32[30] memory roots, uint64 n) = IZetherPool(wtok[0]).poolRoots();
        (w.chainUid, w.root) = (uid, roots[(n - 1) % 30]);
        ZetherPoolTypes.ZetherPoolDelivery memory none;
        ZetherPoolTypes.ZetherPoolAuditorLink memory nolink;
        vm.expectRevert(_sel(IZetherPool.AspRootForbidden.selector));
        IZetherPool(wtok[0]).mtxPoolWithdraw(w, none, nolink, hex"00");
    }

    /// The hidden withdraw checks the same window: an `aspRoot` never posted is `UnknownAspRoot`, after the root check.
    function test_hiddenWithdrawChecksAspRoot() public {
        ZetherPoolTypes.ZetherPoolWithdraw memory p = _w();
        _post(p.aspRoot);
        ZetherPoolTypes.ZetherPoolWithdrawHidden memory w;
        (w.chainUid, w.root, w.aspRoot, w.nullifier) = (p.chainUid, p.root, OTHER_ROOT, p.nullifier);
        (w.recipient, w.relayer, w.fee, w.validUntilBlock) =
        (ZetherTypes.UA.unwrap(alice.ua), p.relayer, p.fee, p.validUntilBlock);
        ZetherPoolTypes.ZetherPoolCredit memory credit;
        ZetherPoolTypes.ZetherPoolCreditSigma memory sigma;
        ZetherPoolTypes.ZetherPoolDelivery memory none;
        ZetherPoolTypes.ZetherPoolAuditorLink memory nolink;
        vm.expectRevert(_sel(IZetherPool.UnknownAspRoot.selector));
        IZetherPool(atok).mtxPoolWithdrawHidden(w, credit, sigma, none, nolink, hex"00");
    }
}
