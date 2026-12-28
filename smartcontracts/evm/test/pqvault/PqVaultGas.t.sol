// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {EnvKit} from "../helpers/EnvKit.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {Vm} from "forge-std/Vm.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {IPqChat} from "../../src/pqchat/IPqChat.sol";
import {IPqVault} from "../../src/pqvault/IPqVault.sol";
import {PqVault} from "../../src/pqvault/PqVault.sol";
import {PqVaultTypes} from "../../src/pqvault/PqVaultTypes.sol";
import {PqVaultBase} from "./PqVaultBase.sol";
import {sizeBaseline} from "../../script/SizeBaseline.sol";

/// PqVault plan V6 (spec §5.14, §5.15): gas rows of `PqVault`, `isolate = true`, so each figure is one transaction's:

// // `vm.lastCallGas()` regular gas (intrinsic and calldata floor included) and the EIP-8037 state gas apart. Signatures go through

// // the stand-in verifier (`MockVerifier`, no work), so a row is `PqVault`'s and the registry's own cost; a real signer adds its

// // verifier's regular gas (FN-DSA-512 about 2.3 M, ML-DSA-65 on the cached key about 5.8 M, an EIP-8355 precompile about 0.2 M).
/// Pins: regular within ±500 gas, state exact (`GAS_MEASURE=true`:
// the figures, no pin); a move needs old -> new figures in its
/// commit. Members are ML-DSA-65 stand-ins; a wrap is 1,688 B packed. **UNAUDITED.**
contract PqVaultGasTest is PqVaultBase {
    uint256 internal constant SLACK = 500;
    /// FN-DSA-512's verifier, regular gas, once per signed write (spec §5.8: the batch sizing rule's 2.3 M).
    uint256 internal constant FNDSA_VERIFY = 2_300_000;

    function _row(string memory what, uint256 regular, uint256 state) internal returns (uint256 r, uint256 s) {
        Vm.Gas memory g = vm.lastCallGas();
        (r, s) = (g.gasTotalUsed, uint256(int256(g.gasStateUsed)));
        emit log_named_uint(string.concat("GAS ", what, " regular"), r);
        emit log_named_uint(string.concat("GAS ", what, " state"), s);
        emit log_named_uint(string.concat("GAS ", what, " total"), r + s);
        if (!vm.envOr("GAS_MEASURE", false)) {
            assertApproxEqAbs(r, regular, SLACK, string.concat(what, " regular"));
            assertEq(s, state, string.concat(what, " state"));
        }
    }

    function _ct(uint256 n) internal pure returns (bytes memory c) {
        c = new bytes(n);
        for (uint256 i; i < n; i += 32) {
            bytes32 x = keccak256(abi.encode(n, i));
            for (uint256 j; j < 32 && i + j < n; ++j) {
                c[i + j] = x[j];
            }
        }
    }

    function _createVault(uint256 n, uint64 nonce, uint8 mode)
        internal
        returns (bytes32 vid, IPqVault.PqVaultCreate memory v)
    {
        IPqChat.Wrap[] memory w;
        (v, w) = _vault(n, nonce, mode, address(vault));
        IUARegistry.UASig memory sig = _createSig(v, address(vault));
        vm.prank(STRANGER);
        vid = vault.createVault(v, w, sig);
    }

    function _item(bytes32 vid, bytes32 epochId, bytes32 author, uint64 nonce, uint256 len, uint8 mode)
        internal
        returns (bytes32)
    {
        IPqVault.PqVaultItem memory it = IPqVault.PqVaultItem(vid, epochId, author, nonce, _ct(len));
        IUARegistry.UASig memory sig = _sig(author, h.item(it, _ds(mode, address(vault))));
        vm.prank(STRANGER);
        return vault.createItem(it, sig);
    }

    function _edit(bytes32 iid, bytes32 epochId, bytes32 author, uint64 nonce, uint32 version, uint8 mode) internal {
        IPqVault.PqVaultEdit memory d = IPqVault.PqVaultEdit(iid, epochId, author, nonce, version, _ct(288));
        IUARegistry.UASig memory sig = _sig(author, h.edit(d, _ds(mode, address(vault))));
        vm.prank(STRANGER);
        vault.editItem(d, sig);
    }

    function _share(bytes32 vid, bytes32 parent, uint64 nonce, uint256 n, uint8 mode) internal returns (bytes32) {
        (IPqVault.PqVaultEpoch memory e, IPqChat.Wrap[] memory w) =
            _epoch(vid, ids[0], nonce, 1, parent, _list(ids[0]), _members(n));
        IUARegistry.UASig memory sig = _sig(e.author, h.epoch(e, _ds(mode, address(vault))));
        vm.prank(STRANGER);
        return vault.rekeyVault(e, w, sig);
    }

    // ----- mode 0 (portable) -----

    function test_gas_personalVault() public {
        (bytes32 vid,) = _createVault(1, 1, 0);
        // CTR-CHAT-0025 / CTR-PQV-0018 (owner 2026-11-23: `groupMode` in the session and create records, one word more, 0 only):
        // 267,160 / 6,675,390 -> 269,208 / 6,724,350
        _row("createVault 1 member, its wrap", 269_208, 6_724_350);
        _item(vid, vid, ids[0], 1, 288, 0);
        _row("createItem 288 B, new list", 169_328, 1_459_620);
        bytes32 iid = _item(vid, vid, ids[0], 2, 288, 0);
        _row("createItem 288 B, warm list", 169_340, 1_263_780);
        _edit(iid, vid, ids[0], 3, 2, 0);
        _row("editItem 288 B, first", 163_499, 1_263_780);
        _edit(iid, vid, ids[0], 4, 3, 0);
        _row("editItem 288 B, later", 163_499, 1_165_860);
        _item(vid, vid, ids[0], 5, 4128, 0);
        _row("createItem 4,128 B", 310_168, 7_138_980);
        _item(vid, vid, ids[0], 6, 16_416, 0);
        _row("createItem 16,416 B", 1_096_600, 25_939_620);
        _share(vid, vid, 7, 2, 0);
        // owner (M) 2026-11-23, CTR-CHAT-0024: members by `(ua, keyId)`, the distinct-UA count:
        // regular 398,975 -> 400,264
        // E-3's replica rule (`_liveAdmin` reads the vault's `home` flag): regular 400,264 -> 400,814
        _row("rekeyVault 1 -> 2 members (share), both wraps", 400_814, 9_943_470);
    }

    function test_gas_sharedVault() public {
        (bytes32 vid, IPqVault.PqVaultCreate memory v) = _createVault(2, 1, 0);
        // CTR-CHAT-0025 / CTR-PQV-0018 (owner 2026-11-23: `groupMode` in the session and create records, one word more, 0 only):
        // 396,184 / 9,747,630 -> 398,232 / 9,796,590
        _row("createVault 2 members, both wraps", 398_232, 9_796_590);
        (vid, v) = _createVault(3, 2, 0);
        IPqVault.PqVaultRemove memory r = IPqVault.PqVaultRemove(vid, vid, 1, _list(ids[2]), ids[0], 1);
        IUARegistry.UASig memory sig = _sig(ids[0], h.remove(r, PqVaultTypes.DS_V));
        vm.prank(STRANGER);
        vault.removeVaultMembers(r, sig);
        // E-3 (the head read from `epochsOf`, A-4): regular 176,568 -> 178,182
        // E-2, A-16 (controller call 2026-11-25: the home flag read once more, the newly flagged count): 178,182 -> 178,950
        _row("removeVaultMembers 1 of 3", 178_950, 1_410_660);
        IPqVault.PqVaultLeave memory l = IPqVault.PqVaultLeave(vid, vid, ids[1], 2);
        sig = _sig(ids[1], h.leave(l, PqVaultTypes.DS_V));
        vm.prank(STRANGER);
        vault.leaveVault(l, sig);
        // E-3 (at home: the head read from `epochsOf`; a member already flagged refused, sc-E-5): regular 111,431 -> 119,566
        _row("leaveVault", 119_566, 195_840);
        (IPqVault.PqVaultEpoch memory e, IPqChat.Wrap[] memory w) =
            _epoch(vid, ids[0], 3, 1, vid, _list(ids[0]), _members(1));
        sig = _sig(e.author, h.epoch(e, PqVaultTypes.DS_V));
        vm.prank(STRANGER);
        vault.rekeyVault(e, w, sig);
        // owner (M) 2026-11-23, CTR-CHAT-0024: members by `(ua, keyId)`, the distinct-UA count:
        // regular 320,352 -> 321,710
        // E-3's replica rule (`_liveAdmin`, `_keeps` read the vault's `home` flag): regular 321,710 -> 322,260
        _row("rekeyVault 3 -> 1 after a removal and a leave", 322_260, 6_773_310);
        (bytes32 v2,) = _createVault(2, 3, 0);
        (e, w) = _epoch(v2, ids[0], 1, 1, v2, _list(ids[0]), _members(1));
        sig = _sig(e.author, h.epoch(e, PqVaultTypes.DS_V));
        vm.prank(STRANGER);
        vault.rekeyVault(e, w, sig);
        // owner (M) 2026-11-23, CTR-CHAT-0024: members by `(ua, keyId)`, the distinct-UA count:
        // regular 310,007 -> 310,972
        // E-3's replica rule (`_liveAdmin` reads the vault's `home` flag): regular 310,972 -> 311,520
        _row("rekeyVault 2 -> 1", 311_520, 6_871_230);
    }

    function test_gas_chunks() public {
        (IPqVault.PqVaultCreate memory v, IPqChat.Wrap[] memory w) = _vault(2, 1, 0, address(vault));
        IUARegistry.UASig memory sig = _createSig(v, address(vault));
        IPqChat.Wrap[] memory first = _slice(w, 0, 1);
        vm.prank(STRANGER);
        bytes32 vid = vault.createVault(v, first, sig);
        IPqChat.Wrap[] memory rest = _slice(w, 1, 2);
        vm.prank(STRANGER);
        vault.addVaultWraps(vid, 1, rest);
        _row("addVaultWraps 1 wrap, completing", 144_280, 2_865_690);
    }

    function _batch(bytes32 vid, uint64 nonce, uint256 n) internal view returns (IPqVault.PqVaultBatch memory b) {
        b = IPqVault.PqVaultBatch(vid, vid, ids[0], nonce, new IPqVault.PqVaultItem[](n));
        for (uint256 i; i < n; ++i) {
            b.items[i] = IPqVault.PqVaultItem(vid, vid, ids[0], nonce + 1 + uint64(i), _ct(288));
        }
    }

    function _createItems(IPqVault.PqVaultBatch memory b) internal {
        IUARegistry.UASig memory sig = _sig(b.author, h.batch(b, PqVaultTypes.DS_V));
        vm.prank(STRANGER);
        vault.createItems(b, sig);
    }

    //    /// The largest batch of password items (288 B) that fits `(regular + state + 2.3 M) x 1.05 <= 60 M` with FN-DSA-512's
    /// verifier added (EIP-8037 inclusion), regular x 1.05 under 2^24 too (spec §5.8, CTR-PQV-0009; expected 33-35).
    function test_gas_createItems() public {
        (bytes32 vid,) = _createVault(1, 1, 0);
        _item(vid, vid, ids[0], 1, 288, 0); // the list exists: the batches below are warm
        _createItems(_batch(vid, 100, 10));
        _row("createItems 10 x 288 B", 700_076, 13_754_700);
        uint256 best;
        uint256 snap = vm.snapshotState();
        for (uint256 n = 20; n <= 50; ++n) {
            _createItems(_batch(vid, 1000, n));
            Vm.Gas memory g = vm.lastCallGas();
            uint256 s = uint256(int256(g.gasStateUsed));
            uint256 asked = (g.gasTotalUsed + FNDSA_VERIFY + s) * 105 / 100;
            vm.revertToState(snap);
            if (asked > 60_000_000 || (g.gasTotalUsed + FNDSA_VERIFY) * 105 / 100 >= 1 << 24) break;
            best = n;
        }
        emit log_named_uint("BATCH largest createItems of 288 B items within 60 M (FN-DSA-512)", best);
        _createItems(_batch(vid, 1000, best));
        _row(string.concat("createItems ", vm.toString(best), " x 288 B (the largest)"), 2_314_024, 52_020_000);
        if (!vm.envOr("GAS_MEASURE", false)) assertEq(best, 39, "the largest batch");
    }

    // ----- mode 1 (chain-bound, spec §5.15) -----

    function test_gas_mode1() public {
        (bytes32 vid,) = _createVault(1, 1, 1);
        // CTR-CHAT-0025 / CTR-PQV-0018 (owner 2026-11-23: `groupMode` in the session and create records, one word more, 0 only):
        // 267,160 / 6,773,310 -> 269,208 / 6,822,270
        _row("mode 1: createVault 1 member, its wrap", 269_208, 6_822_270);
        _item(vid, vid, ids[0], 1, 288, 1);
        bytes32 iid = _item(vid, vid, ids[0], 2, 288, 1);
        _row("mode 1: createItem 288 B, warm list", 154_593, 1_263_780);
        _edit(iid, vid, ids[0], 3, 2, 1);
        // CTR-CHAT-0025 / CTR-PQV-0018 (owner 2026-11-23: `groupMode` in the session and create records, one word more, 0 only):
        // 148,752 / 1,263,780 -> 149,283 / 1,263,780
        _row("mode 1: editItem 288 B, first", 149_283, 1_263_780);
        _share(vid, vid, 4, 2, 1);
        _row("mode 1: rekeyVault 1 -> 2 members (share), both wraps", 396_184, 9_943_470);
    }

    // ----- the per-vault UA (spec §5.14: a personal vault's FN-DSA-512 UA with its KEM key, per hosting chain) -----

    function test_gas_perVaultUaRegistration() public {
        bytes memory key = new bytes(897); // FN-DSA-512: header 0x09 (logn 9), coefficients below q
        key[0] = 0x09;
        key[896] = 0x63;
        IUARegistry.UAAttrs memory a;
        a.kem = _kem(99);
        _register(p, UAKinds.FNDSA512, key, a, _pop(p, UAKinds.FNDSA512, key, a), "");
        // ZAP-0054 Task 25c (UAAttrs.paymentKems: the face's deeper calldata checks, the attrs copied for UARegistered, the
        // entries' loop): regular 459,203 -> 462,195
        // CTR-UA-0079 (the KEM key check at registration): regular 462,195 -> 566,205; its tighter form: 566,205 -> 547,067
        _row("register a per-vault FN-DSA-512 UA with its KEM key (stand-in verifier)", 547_067, 5_405_490);
    }

    // ----- the release -----

    /// The release's deployment through the factory:
    // one transaction within the 60 M every transaction asks (CTR-TOK-0030's line,
    /// 33,594 B at PqChat's split), regular x 1.05 under 2^24.
    function test_gas_deployImplementation() public {
        bytes memory code = type(PqVault).creationCode;
        vm.prank(REGISTRAR);
        address r = f.deployImplementation(
            IOpenFactory.ReleaseId(4, 0, 2),
            1,
            IPqVault.initialize.selector,
            type(IPqVault).interfaceId,
            code,
            "",
            EnvKit.uidOf(address(f))
        );
        Vm.Gas memory g = vm.lastCallGas();
        (uint256 regular, uint256 state) = (uint256(g.gasTotalUsed) * 64 / 63, uint256(int256(g.gasStateUsed)));
        uint256 asked = (regular + state) * 105 / 100;
        emit log_named_uint("SIZE PqVault runtime", r.code.length);
        emit log_named_uint("SIZE PqVault init", code.length);
        emit log_named_uint("GAS deployImplementation PqVault regular x 64/63", regular);
        emit log_named_uint("GAS deployImplementation PqVault state", state);
        emit log_named_uint("GAS deployImplementation PqVault asked x 1.05", asked);
        assertLe(r.code.length, 33_594, "the one-transaction deploy line (stop and ask past it)");
        assertLt(regular * 105 / 100, 1 << 24, "regular gas x 1.05 under 2^24 (EIP-7825)");
        assertLe(asked, 60_000_000, "the release transaction asks at most 60 M");
        if (!vm.envOr("GAS_MEASURE", false)) {
            //            // CTR-CHAT-0023 (`PqGroupBase._authorOf`, the hook `PqChat` overrides for its blobs that keep a signature; PqVault's
            // behaviour and gas rows unchanged):
            // 30,421 -> 30,431 B; state 47,119,410 -> 47,134,710 (+10 x 1,530); regular
            // 2,062,717 unchanged
            // owner (M) 2026-11-23, CTR-CHAT-0024: members by `(ua, keyId)`, the distinct-UA count:
            // 30,431 -> 30,825 B; regular
            // 2,062,717 -> 2,087,684; state 47,134,710 -> 47,737,530 (+394 x 1,530)
            // CTR-PQV-0018 (2026-11-23, `groupMode` in the create record, 0 only, the last field):
            // 30,825 -> 31,786 B; regular
            // 2,087,684 -> 2,150,099; state 47,737,530 -> 49,207,860 (+961 x 1,530)
            // TreeKEM T3a part 1 (`PqGroupBase._land` split): 31,786 -> 31,826 B; regular 2,150,099 -> 2,154,260; state
            // 49,207,860 -> 49,269,060 (+40 x 1,530)
            // E-3 (Change 2026-11-24: `leaveVault` / `removeVaultMembers` at the head with the lag, A-4; the replica rule in
            // `PqGroupBase`): 31,826 -> 32,131 B; regular 2,154,260 -> 2,172,984; state 49,269,060 -> 49,735,710
            // (+305 x 1,530)
            // E-2, A-16 (controller call 2026-11-25): 32,131 -> 32,619 B; regular 2,172,984 -> 2,204,192; state
            // 49,735,710 -> 50,482,350 (+488 x 1,530)
            // A-15 (controller call 2026-11-25: an empty `addVaultWraps` is `PqVaultShape`): 32,619 -> 32,652 B; regular
            // 2,204,192 -> 2,208,353; state 50,482,350 -> 50,532,840 (+33 x 1,530)
            // Contract toolchain round 2026-11-29 (solc 0.8.38, OpenZeppelin 5.7.0 codegen): 32,652 -> 32,573 B; regular
            // 2,208,353 -> 2,202,112; state 50,532,840 -> 50,411,970 (-79 x 1,530)
            assertEq(r.code.length, sizeBaseline("PqVault"), "the PqVault runtime (size-baseline/ row)");
            assertApproxEqAbs(regular, 2_202_112, SLACK, "deployImplementation regular");
            assertEq(state, 50_411_970, "deployImplementation state");
        }
    }

    function test_gas_createInstance() public {
        bytes memory init = abi.encodeCall(IPqVault.initialize, (MetaTxLib.pad(STRANGER)));
        vm.prank(STRANGER);
        f.createInstance(IOpenFactory.ReleaseId(4, 0, 1), "gas", init);
        // public wraps A1 (PWR-0018: the creation engine in OpenFactoryLib, one DELEGATECALL more): regular 189,493 -> 194,387
        _row("createInstance PqVault", 194_387, 1_328_040);
    }
}
