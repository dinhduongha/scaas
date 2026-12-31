// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IPqzPool} from "../../src/pqz/pool/IPqzPool.sol";
import {IPqzSecondAuditor, IPqzSecondAuditorTax} from "../../src/pqz/IPqzSecondAuditor.sol";
import {IPqzTaxedPayment} from "../../src/pqz/IPqzTaxedPayment.sol";
import {Test, Vm} from "forge-std/Test.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {ITokenModules} from "../../src/metatx/ITokenModule.sol";
import {GovernanceBits} from "../../src/governance/GovernanceBits.sol";
import {EnvKit} from "../helpers/EnvKit.sol";
import {IMetaTokenV2} from "../../src/metatx/IMetaTokenV2.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {MtxHash} from "../helpers/MtxHash.sol";
import {Erc7739Kit} from "../helpers/Erc7739Kit.sol";
import {IZetherToken} from "../../src/zether/IZetherToken.sol";
import {IConfidentialWrappedToken} from "../../src/confidential/IConfidentialToken.sol";
import {IUALedger} from "../../src/metatx/IUALedger.sol";
import {IWrappedToken} from "../../src/metatx/IWrappedToken.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";

interface ILive {
    function kind() external view returns (uint8);
    function factory() external view returns (address);
    function COMPLIANCE_REGISTRY_CODEHASH() external view returns (bytes32);
}

/// @dev The direct (unsigned) Zether entries that check `beneficiaryUA` first (`_intendedBeneficiary`), one name each; the
///      payments left the differential (`_argsMoved`, ABS-0010).
interface IZetherDirect {
    function mtxUnshield(IZetherToken.ZetherBurn calldata, uint256, bytes32, bytes calldata) external;
    function mtxUnshieldUnwrap(
        IZetherToken.ZetherBurn calldata,
        IConfidentialWrappedToken.Unwrap calldata,
        bytes calldata
    ) external;
}

/// @notice T66b §10, the differential test per entry (the registry's R2 `test_diff` pattern): the pre-split body (the
///         release at d142b57c, built by `script/modules/legacy_artifacts.py build` into out/t66b-legacy/, its libraries by
///         CREATE2) against stub + module, on the same clone, state and caller. The clone's code is the EIP-1167 proxy with
///         its env; swapping the 20-byte implementation address in it (`vm.etch`) runs the same address and storage
///         through the other implementation. Per call: success, return or revert data, logs (emitter, topics, data), every
///         storage write (the clone's and any other account's) in order, and every call out (CALL / STATICCALL / CALLCODE / CREATE, value and data)
///         to an account that is neither a library nor a module, in order. The rows are one call per external function with
///         sample arguments (`legacy_artifacts.py`), from each caller the test names; a fuzz row takes any selector of the
///         kind with any tail.
abstract contract LegacyDiff is Test {
    address internal constant CREATE2_DEPLOYER = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    string internal constant DIR = "out/t66b-legacy/";
    /// @dev Old implementation per (kind, factory, core args).
    mapping(bytes32 => address) internal legacyImpl;
    address[] internal routing; // libraries (old and new) and modules: accesses to them are routing, not behaviour
    uint256 internal diffed;
    uint256 internal bothOk;
    /// @dev The token under `_diff`'s chain word: its new side's `renounceAdmin(bytes32)` and `transferAdmin(bytes32,bytes32)` take it (CTR-GOV-0027),
    ///      and every other direct admin entry (CTR-GOV-0028, `_f3Words`).
    bytes32 internal r3Uid;

    function _legacyLibs() internal {
        if (routing.length != 0) return;
        string memory j = vm.readFile(string.concat(DIR, "libs.json"));
        bytes32 s = vm.parseJsonBytes32(j, ".salt");
        for (uint256 i;; ++i) {
            string memory p = string.concat(".libs[", vm.toString(i), "]");
            if (!vm.keyExistsJson(j, p)) break;
            address a = vm.parseJsonAddress(j, string.concat(p, ".addr"));
            if (a.code.length == 0) {
                (bool ok,) = CREATE2_DEPLOYER.call(bytes.concat(s, vm.parseJsonBytes(j, string.concat(p, ".init"))));
                require(ok && a.code.length != 0, "legacy library");
            }
            routing.push(a);
        }
    }

    function _kindFile(uint8 k) internal view returns (string memory) {
        return
            vm.readFile(string.concat(DIR, k == type(uint8).max ? "dex" : string.concat("k", vm.toString(k)), ".json"));
    }

    /// @dev The pre-split implementation of `token`'s kind for its factory (the regulated kinds with the registry code hash).
    function _legacyFor(address token, uint8 k) internal returns (address impl) {
        _legacyLibs();
        address f = ILive(token).factory();
        bytes memory core =
            k >= 8 && k != type(uint8).max ? abi.encode(ILive(token).COMPLIANCE_REGISTRY_CODEHASH()) : bytes("");
        bytes32 id = keccak256(abi.encode(k, f, core));
        impl = legacyImpl[id];
        if (impl != address(0)) return impl;
        bytes memory init = bytes.concat(vm.parseJsonBytes(_kindFile(k), ".init"), abi.encode(f, core));
        assembly ("memory-safe") {
            impl := create(0, add(init, 32), mload(init))
        }
        require(impl != address(0), "legacy implementation");
        legacyImpl[id] = impl;
        address[] memory ms = ITokenModules(_implOf(token)).modules();
        for (uint256 i; i < ms.length; ++i) {
            routing.push(ms[i]);
        }
    }

    /// @dev The implementation in an EIP-1167 clone's code (bytes 10..30).
    function _implOf(address token) internal view returns (address a) {
        bytes memory c = token.code;
        require(c.length >= 45 && c[0] == 0x36 && c[9] == 0x73, "not a clone");
        assembly ("memory-safe") {
            a := shr(96, mload(add(c, 42)))
        }
    }

    function _withImpl(bytes memory c, address impl) internal pure returns (bytes memory out) {
        out = bytes.concat(c);
        for (uint256 i; i < 20; ++i) {
            out[10 + i] = bytes20(impl)[i];
        }
    }

    struct Run {
        bool ok;
        bytes ret;
        Vm.Log[] logs;
        bytes32[] writes; // account, slot, value, account, slot, value, ...
        bytes[] calls; // abi.encode(kind, account, value, data)
    }

    function _run(address token, address caller, bytes memory data) internal returns (Run memory r) {
        vm.recordLogs();
        vm.startStateDiffRecording();
        vm.prank(caller);
        (r.ok, r.ret) = token.call(data);
        VmSafe.AccountAccess[] memory acc = _from(vm.stopAndReturnStateDiff(), token, caller);
        r.logs = vm.getRecordedLogs();
        // writes from every frame (a module's or a library's frame writes the clone's storage); calls out only from frames
        // that are not routing
        uint256 nw;
        uint256 nc;
        for (uint256 i; i < acc.length; ++i) {
            for (uint256 j; j < acc[i].storageAccesses.length; ++j) {
                if (acc[i].storageAccesses[j].isWrite && !acc[i].storageAccesses[j].reverted) ++nw;
            }
            if (_behaviour(acc[i].kind) && !_routing(acc[i].account)) ++nc;
        }
        r.writes = new bytes32[](3 * nw);
        r.calls = new bytes[](nc);
        (nw, nc) = (0, 0);
        for (uint256 i; i < acc.length; ++i) {
            for (uint256 j; j < acc[i].storageAccesses.length; ++j) {
                VmSafe.StorageAccess memory s = acc[i].storageAccesses[j];
                if (!s.isWrite || s.reverted) continue;
                (r.writes[nw], r.writes[nw + 1], r.writes[nw + 2]) =
                (bytes32(uint256(uint160(s.account))), s.slot, s.newValue);
                nw += 3;
            }
            if (_behaviour(acc[i].kind) && !_routing(acc[i].account)) {
                r.calls[nc++] = abi.encode(acc[i].kind, acc[i].account, acc[i].value, acc[i].data, acc[i].reverted);
            }
        }
    }

    /// @dev The accesses from the call under test on (the recording can hold earlier ones of the same test, e.g. the
    ///      legacy libraries' deployment).
    function _from(VmSafe.AccountAccess[] memory acc, address token, address caller)
        internal
        pure
        returns (VmSafe.AccountAccess[] memory out)
    {
        uint256 s;
        while (
            s < acc.length
                && !(acc[s].kind == VmSafe.AccountAccessKind.Call
                    && acc[s].account == token
                    && acc[s].accessor == caller)
        ) ++s;
        require(s < acc.length, "the call under test is not in the recording");
        out = new VmSafe.AccountAccess[](acc.length - s);
        for (uint256 i; i < out.length; ++i) {
            out[i] = acc[s + i];
        }
    }

    function _behaviour(VmSafe.AccountAccessKind k) internal pure returns (bool) {
        return k == VmSafe.AccountAccessKind.Call || k == VmSafe.AccountAccessKind.StaticCall
            || k == VmSafe.AccountAccessKind.CallCode || k == VmSafe.AccountAccessKind.Create
            || k == VmSafe.AccountAccessKind.SelfDestruct;
    }

    function _routing(address a) internal view returns (bool) {
        for (uint256 i; i < routing.length; ++i) {
            if (routing[i] == a) return true;
        }
        return false;
    }

    /// @dev One differential call: the clone through its own (new) implementation, then through the pre-split one, from
    ///      the same state.
    function _diff(address token, address oldImpl, address caller, bytes memory data, string memory what) internal {
        bytes memory code = token.code;
        r3Uid = EnvKit.codeUidOf(token);
        uint256 snap = vm.snapshotState();
        Run memory n = _run(token, caller, _r3Call(data));
        n.calls = _intendedCalls(token, n.calls);
        n.writes = _intendedWrites(token, n.writes);
        vm.revertToState(snap);
        vm.etch(token, _withImpl(code, oldImpl));
        Run memory o = _run(token, caller, data);
        vm.revertToStateAndDelete(snap);
        o.ret = _intended(token, data, o);
        _r3Old(o);
        _intendedBeneficiary(token, data, n, o);
        _intendedWrapTooSmall(token, data, n, o);
        assertEq(n.ok, o.ok, string.concat(what, ": outcome"));
        assertEq(n.ret, o.ret, string.concat(what, ": return / revert data"));
        assertEq(n.logs.length, o.logs.length, string.concat(what, ": log count"));
        for (uint256 i; i < n.logs.length; ++i) {
            assertEq(n.logs[i].emitter, o.logs[i].emitter, string.concat(what, ": log emitter"));
            assertEq(n.logs[i].topics, o.logs[i].topics, string.concat(what, ": log topics"));
            assertEq(n.logs[i].data, o.logs[i].data, string.concat(what, ": log data"));
        }
        assertEq(n.writes, o.writes, string.concat(what, ": storage writes"));
        if (n.calls.length != o.calls.length) {
            for (uint256 i; i < n.calls.length && i < 6; ++i) {
                (VmSafe.AccountAccessKind ck, address ca,,,) =
                    abi.decode(n.calls[i], (VmSafe.AccountAccessKind, address, uint256, bytes, bool));
                emit log_named_address(string.concat("new call out kind ", vm.toString(uint8(ck))), ca);
            }
            for (uint256 i; i < o.calls.length && i < 6; ++i) {
                (VmSafe.AccountAccessKind ck, address ca,,,) =
                    abi.decode(o.calls[i], (VmSafe.AccountAccessKind, address, uint256, bytes, bool));
                emit log_named_address(string.concat("old call out kind ", vm.toString(uint8(ck))), ca);
            }
        }
        assertEq(n.calls.length, o.calls.length, string.concat(what, ": calls out"));
        for (uint256 i; i < n.calls.length; ++i) {
            assertEq(n.calls[i], o.calls[i], string.concat(what, ": call out"));
        }
        ++diffed;
        if (n.ok) ++bothOk;
    }

    /// @dev The expected side: the pre-split answer (d142b57c) with the behaviour added on purpose after it, each named with
    ///      its rule; every other byte is compared as before. Group 3l (CTR-TOK-0031, docs/superpowers/specs/2026-11-10-wrap-
    ///      limits.md §2, commit 7ba002dc): `validBits()` of the six wrapped kinds 1, 3, 5, 9, 11, 13 adds bits 25
    ///      `WRAP_LIMIT`, 26 `WRAP_LIST`, 27 `REDEEMER` (`GovernanceBits.WRAP_CONTROLS`) to the old answer. Bit 24 `PQZ_PROOF`
    ///      of the PQZ kinds predates d142b57c (3h T61) and is in both answers. Round 3s (CTR-GOV-0024, spec
    ///      2026-11-10-token-lists.md §3): `validBits()` of the regulated kinds 8-13 adds bit 28 `KYC`
    ///      (`GovernanceBits.REGULATED`). Round 3t (CTR-PQZ-0036, spec 2026-11-11-verifier-fee.md §7.3): `pqzVerifyConfig()` of
    ///      the PQZ kinds 4, 5, 12, 13 appends `verifierFee`, `verifierFeeMax`, `verifierFeePending`, `verifierFeeEta` to the
    ///      seven old words; a token created without a fee reads 0 for the four. The three-key model (CTR-PQZ-0037): then
    ///      `pqzOwnKey`, `pqzOpening`, both 0 on the differential's tokens (class `registry`). Owner 2026-11-12 (CTR-MTX-0086): the old
    ///      `receiverFeeDigest` answer is checked as the digest under the `UAReceiverFee` typehash, then expected under
    ///      `UAPayeeFee`'s (the same members, the same payment hash, domain and arguments).
    function _intended(address token, bytes memory data, Run memory o) internal view returns (bytes memory) {
        if (o.ok && o.ret.length == 7 * 32 && bytes4(data) == bytes4(keccak256("pqzVerifyConfig()"))) {
            return bytes.concat(o.ret, new bytes(6 * 32));
        }
        // payment from state: four views of the regulated kinds 8-13 append fields to their old words, all 0 on the
        // differential's tokens (no freeze, pause, order or rate change): `freezeOf` its `ref` and `refAct`, `regulatedConfig`
        // its `pauseRef` and `pauseAct` (PFS-0023), `order` its `orderId`, `documentHash` and `reasonRef` (PFS-0020),
        // `taxConfig` its `rateVersion` (PFS-0014)
        if (o.ok && _kindOf(token) >= 8 && _kindOf(token) <= 13) {
            bytes4 s = bytes4(data);
            if (s == bytes4(keccak256("freezeOf(bytes32)")) && o.ret.length == 5 * 32) {
                return bytes.concat(o.ret, new bytes(2 * 32));
            }
            if (s == bytes4(keccak256("regulatedConfig()")) && o.ret.length == 7 * 32) {
                return bytes.concat(o.ret, new bytes(2 * 32));
            }
            if (s == bytes4(keccak256("order(bytes32)")) && o.ret.length == 6 * 32) {
                return bytes.concat(o.ret, new bytes(3 * 32));
            }
            if (s == bytes4(keccak256("taxConfig()")) && o.ret.length == 7 * 32) {
                return bytes.concat(o.ret, new bytes(32));
            }
        }
        // the three-key model (CTR-PQZ-0041): `pqzAccount` appends `rollSeq` (0: no signed rollover in the differential)
        if (o.ok && o.ret.length == 10 * 32 && bytes4(data) == bytes4(keccak256("pqzAccount(bytes32,uint64)"))) {
            return bytes.concat(o.ret, new bytes(32));
        }
        // the three-key model (CTR-PQZ-0041): the PQZ kinds' allow-list appends `mtxRollOverSigned`, `ABSOLUTE` (fee class 1);
        // then the pool's hidden deposit (PQP-0020): `mtxPoolDepositHidden`'s direct overload, `ABSOLUTE`; the transfer
        // with a second auditor (SAU-0030), its direct overload, `ABSOLUTE`; on 12 and 13 last the taxed confidential payment
        // (PTX-0030): `mtxConfidentialPayWithTax`'s direct overload, then its form with a second auditor, `ABSOLUTE`
        if (o.ok && bytes4(data) == bytes4(keccak256("mtxSelectors()")) && _pqzKind(_kindOf(token))) {
            (bytes4[] memory s, uint8[] memory c, uint8[] memory a) = abi.decode(o.ret, (bytes4[], uint8[], uint8[]));
            uint256 more = uint8(_kindOf(token)) >= 12 ? 5 : 3;
            bytes4[] memory s2 = new bytes4[](s.length + more);
            uint8[] memory c2 = new uint8[](s.length + more);
            uint8[] memory a2 = new uint8[](s.length + more);
            for (uint256 i; i < s.length; ++i) {
                (s2[i], c2[i], a2[i]) = (_argsMovedSel(s[i]), c[i], a[i]);
            }
            (s2[s.length], c2[s.length]) =
            (
                bytes4(
                    keccak256(
                        "mtxRollOverSigned(bytes32,uint64,uint64,uint64[],uint64,(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[]))"
                    )
                ),
                1
            );
            (s2[s.length + 1], c2[s.length + 1]) = (IPqzPool.mtxPoolDepositHidden.selector, 1);
            (s2[s.length + 2], c2[s.length + 2]) = (IPqzSecondAuditor.mtxConfidentialTransferSecondAuditor.selector, 1);
            if (more == 5) {
                (s2[s.length + 3], c2[s.length + 3]) = (IPqzTaxedPayment.mtxConfidentialPayWithTax.selector, 1);
                (s2[s.length + 4], c2[s.length + 4]) =
                (IPqzSecondAuditorTax.mtxConfidentialPayWithTaxSecondAuditor.selector, 1);
            }
            return abi.encode(s2, c2, a2);
        }
        // ABS-0010: the Zether kinds' three payments under their new selectors (`_argsMovedSel`); on 10 and 11 last the taxed
        // confidential payment (ZTX-0020): `mtxConfidentialPayWithTax`'s direct overload, `ABSOLUTE`. SAU-0030: the second
        // auditor's transfer after the base list, its taxed payment after the taxed one, the direct overloads, `ABSOLUTE`
        if (o.ok && bytes4(data) == bytes4(keccak256("mtxSelectors()")) && _zetherKind(_kindOf(token))) {
            (bytes4[] memory s, uint8[] memory c, uint8[] memory a) = abi.decode(o.ret, (bytes4[], uint8[], uint8[]));
            uint256 n = s.length + (_kindOf(token) >= 10 ? 3 : 1);
            (bytes4[] memory s2, uint8[] memory c2, uint8[] memory a2) =
                (new bytes4[](n), new uint8[](n), new uint8[](n));
            for (uint256 i; i < s.length; ++i) {
                (s2[i], c2[i], a2[i]) = (_argsMovedSel(s[i]), c[i], a[i]);
            }
            (s2[s.length], c2[s.length]) = (0xcdc07962, 1);
            if (n > s.length + 1) {
                (s2[n - 2], c2[n - 2]) = (0x0297f1c5, 1);
                (s2[n - 1], c2[n - 1]) = (0x1dd82ecd, 1);
            }
            return abi.encode(s2, c2, a2);
        }
        if (o.ok && o.ret.length == 32 && bytes4(data) == bytes4(0x7c4fa261)) {
            bytes memory args = new bytes(data.length - 4);
            for (uint256 i; i < args.length; ++i) {
                args[i] = data[i + 4];
            }
            (MetaTxLib.UAMetaTransfer memory t, uint256 fee, address to, uint256 until) =
                abi.decode(args, (MetaTxLib.UAMetaTransfer, uint256, address, uint256));
            bytes32 sep = Erc7739Kit.separator(token);
            bytes32 old = keccak256(
                abi.encodePacked(
                    hex"1901",
                    sep,
                    keccak256(
                        abi.encode(
                            bytes32(0xb12d2a080dcf6d9edea1a63b0fd3a59ebffa656c929d21f676d1f1507c75021a),
                            MtxHash.hashStruct(t),
                            fee,
                            to,
                            until
                        )
                    )
                )
            );
            require(abi.decode(o.ret, (bytes32)) == old, "receiverFeeDigest: the old answer");
            return abi.encode(
                keccak256(
                    abi.encodePacked(
                        hex"1901",
                        sep,
                        keccak256(
                            abi.encode(
                                bytes32(0x8a3955a6c3529266f588d56c7bfd28bdd0b5ad194fc9ca4428e159686a16c7ca),
                                MtxHash.hashStruct(t),
                                fee,
                                to,
                                until
                            )
                        )
                    )
                )
            );
        }
        if (!o.ok || o.ret.length != 32 || bytes4(data) != bytes4(keccak256("validBits()"))) return o.ret;
        uint8 k = _kindOf(token);
        uint256 b = abi.decode(o.ret, (uint256));
        if (k >= 8 && k <= 13) b |= uint256(1) << GovernanceBits.KYC;
        if (k == 1 || k == 3 || k == 5 || k == 9 || k == 11 || k == 13) b |= GovernanceBits.WRAP_CONTROLS;
        if (k == type(uint8).max) b |= uint256(1) << GovernanceBits.CLOSED_MARKETS; // the DEX, CTR-DEX-0032
        // round 3zb + 3zc (CTR-GOV-0029, CTR-GOV-0030): bit 30 `BURNER` on the Normal kinds, bit 31 `SUPPLY_CAP_ADJUSTABLE` on the
        // wrapped kinds
        if (k == 0 || k == 2 || k == 4 || k == 8 || k == 10 || k == 12) b |= uint256(1) << GovernanceBits.BURNER;
        if (k == 1 || k == 3 || k == 5 || k == 9 || k == 11 || k == 13) {
            b |= uint256(1) << GovernanceBits.SUPPLY_CAP_ADJUSTABLE;
        }
        // set-auditor A1 (CTR-GOV-0031): bit 32 `AUDITOR` on the confidential kinds 2-5 and 10-13
        if ((k >= 2 && k <= 5) || (k >= 10 && k <= 13)) b |= GovernanceBits.AUDITOR_BITS;
        // CTR-GOV-0035, CTR-GOV-0036: bits 33, 34 on the kinds of the taxed confidential payment
        if (k >= 10 && k <= 13) b |= GovernanceBits.CONF_TAX_BITS;
        return abi.encode(b);
    }

    /// @dev CTR-ZTH-0005's Change of 2026-12-08 (owner 2026-12-15, on the fuzz counterexample `DiffZetherReg10Test.
    ///      test_diff_unregisteredBeneficiary`): the direct Zether transfer and unshield entries check a non-zero
    ///      `beneficiaryUA` under the unshield's recipient rule (`ZetherLayer._requireBeneficiary`) before the library;
    ///      d142b57c went on to the library (and `mtxUnshield` to its recipient's checks). Where both sides reverted and the
    ///      new side's revert is that rule's error on `beneficiaryUA`, the expected side is that error, the old side's calls
    ///      out before the check, then the check's own `kindOf(beneficiaryUA)` read of the UA registry (a derived id only).
    ///      Every other run is compared as before.
    function _intendedBeneficiary(address token, bytes memory data, Run memory n, Run memory o) internal view {
        if (o.ok || n.ok || data.length < 4 + 5 * 32) return;
        bytes4 s = bytes4(data);
        if (s != IZetherDirect.mtxUnshield.selector && s != IZetherDirect.mtxUnshieldUnwrap.selector) return;
        uint256 at = 4 + 3 * 32; // the byte offset of `beneficiaryUA` in `data`: word 3 of ZetherBurn
        if (at + 32 > data.length) return;
        bytes32 b = _wordAt(data, at);
        if (b == 0) return;
        address reg = IUALedger(token).registry();
        bytes memory err;
        bool read = !UAKinds.inNativeSpace(b);
        if (!read) {
            address a = address(uint160(uint256(b)));
            if (a == MetaTxLib.SHIELD_POOL) err = abi.encodeWithSelector(IUALedger.ShieldPoolNotPayable.selector);
            else if (a == MetaTxLib.UA_POOL) err = abi.encodeWithSelector(IUALedger.UAPoolNotPayable.selector);
            else return;
        } else {
            uint16 k = IUARegistry(reg).kindOf(b);
            if (k == 0) err = abi.encodeWithSelector(IUALedger.UANotRegistered.selector, b);
            else if (!UAKinds.isSigning(k)) err = abi.encodeWithSelector(IUALedger.UAKindNotAccepted.selector, b, k);
            else return;
        }
        if (keccak256(n.ret) != keccak256(err)) return;
        uint256 m = n.calls.length;
        if (read) {
            if (m == 0) return;
            --m;
        }
        if (o.calls.length < m) return;
        bytes[] memory c = new bytes[](n.calls.length);
        for (uint256 i; i < m; ++i) {
            c[i] = o.calls[i];
        }
        if (read) {
            c[m] = abi.encode(
                VmSafe.AccountAccessKind.StaticCall, reg, uint256(0), abi.encodeCall(IUARegistry.kindOf, (b)), true
            );
        }
        (o.ret, o.calls) = (err, c);
    }

    /// @dev CTR-TOK-0004's Change of 2026-12-04 (owner; on the fuzz counterexample `DiffRegulatedTest.test_diff_wrapZero`):
    ///      a wrap pulls only `used`, the least amount that mints `⌊amount·num/den⌋`, and `used == 0` is `WrapTooSmall`
    ///      before any transfer (`WrappedLib._used`); d142b57c pulled `amount` first (its reserve check, `transferFrom`, the
    ///      measured delta) and refused a zero mint after the pull. For the direct wraps (`wrap` both forms, `wrapToUA`,
    ///      `mtxWrapShield`) where both sides reverted, the new side's revert is `WrapTooSmall` and the amount's nominal mint
    ///      is 0 (`previewWrap`), the expected side is that error and the old side's calls out before its first call to the
    ///      leg's underlying. Every other run is compared as before.
    function _intendedWrapTooSmall(address token, bytes memory data, Run memory n, Run memory o) internal view {
        bytes memory err = abi.encodeWithSelector(IWrappedToken.WrapTooSmall.selector);
        if (o.ok || n.ok || keccak256(n.ret) != keccak256(err) || data.length < 4 + 32) return;
        bytes4 s = bytes4(data);
        address u;
        uint256 amount;
        if (s == bytes4(keccak256("wrap(uint256)"))) {
            (u, amount) = (IWrappedToken(token).underlying(), uint256(_wordAt(data, 4)));
        } else if (
            s == bytes4(keccak256("wrap(address,uint256)")) || s == IWrappedToken.wrapToUA.selector
                || s == IConfidentialWrappedToken.mtxWrapShield.selector
        ) {
            if (data.length < 4 + 2 * 32) return;
            (u, amount) = (address(uint160(uint256(_wordAt(data, 4)))), uint256(_wordAt(data, 4 + 32)));
        } else {
            return;
        }
        (bool ok, bytes memory r) = token.staticcall(abi.encodeCall(IWrappedToken.previewWrap, (u, amount)));
        if (!ok || abi.decode(r, (uint256)) != 0) return;
        uint256 m;
        for (; m < o.calls.length; ++m) {
            (, address a,,,) = abi.decode(o.calls[m], (VmSafe.AccountAccessKind, address, uint256, bytes, bool));
            if (a == u) break;
        }
        bytes[] memory c = new bytes[](m);
        for (uint256 i; i < m; ++i) {
            c[i] = o.calls[i];
        }
        (o.ret, o.calls) = (err, c);
    }

    function _wordAt(bytes memory d, uint256 at) internal pure returns (bytes32 w) {
        assembly ("memory-safe") {
            w := mload(add(add(d, 32), at))
        }
    }

    /// @dev Round 3zc (CTR-GOV-0030, spec 2026-11-13-burner-wrap-caps.md §3.3): every wrap and unwrap writes the counter
    ///      `totalWrapped` (`scaas.underlying` + 6), a slot the pre-split release does not have; that one slot of the token
    ///      leaves the new side's writes. Every other write is compared as before.
    function _intendedWrites(address token, bytes32[] memory w) internal pure returns (bytes32[] memory out) {
        bytes32 counter = bytes32(uint256(0x38d6f7edefffa65376a58a6aced8a2c86698d3a0b5d15a785f69ed89d0cd1000) + 6);
        out = new bytes32[](w.length);
        uint256 n;
        for (uint256 i; i + 2 < w.length; i += 3) {
            if (w[i] == bytes32(uint256(uint160(token))) && w[i + 1] == counter) continue;
            (out[n], out[n + 1], out[n + 2]) = (w[i], w[i + 1], w[i + 2]);
            n += 3;
        }
        assembly ("memory-safe") { mstore(out, n) }
    }

    /// @dev CTR-DEX-0032 / CTR-DEX-0018 (fix2-dex, owner 2026-11-12): the DEX reads a token's kind from its factory at use
    ///      (`versionOf`, a STATICCALL) where it read its `setMarket` record before; those reads are the intended new calls
    ///      out of the DEX and leave the comparison, to the DEX's `factory()` only. Every other call out of either side is
    ///      compared as before.
    function _intendedCalls(address token, bytes[] memory calls) internal view returns (bytes[] memory out) {
        if (_kindOf(token) != type(uint8).max) return calls;
        (, bytes memory fr) = token.staticcall(abi.encodeWithSignature("factory()"));
        address factory = abi.decode(fr, (address)); // only the DEX's own factory read leaves (Fable fix2 N-2)
        out = new bytes[](calls.length);
        uint256 n;
        for (uint256 i; i < calls.length; ++i) {
            (VmSafe.AccountAccessKind k, address to,, bytes memory d,) =
                abi.decode(calls[i], (VmSafe.AccountAccessKind, address, uint256, bytes, bool));
            if (
                k == VmSafe.AccountAccessKind.StaticCall && to == factory && d.length >= 4
                    && bytes4(d) == bytes4(keccak256("versionOf(address)"))
            ) continue;
            out[n++] = calls[i];
        }
        assembly ("memory-safe") { mstore(out, n) }
    }

    /// @dev Round 3r R3 (CTR-GOV-0023, spec 2026-11-10-admin-not-owner.md §4.1-§4.3): d142b57c's ownership names are the admin
    ///      names now, same arguments, storage and rules. A row of an old entry runs on the new side under its new selector;
    ///      the old side's revert selector, event topic0 and the selector of each call it records (the call under test is the
    ///      first) are read under the new names. T6 (§4.1's row "Compliance registry names in the regulated code"): the
    ///      regulated kinds' `REGISTRY_CODEHASH()` and three registry errors likewise. Owner 2026-11-12 (CTR-MTX-0086): the
    ///      payee-fee names, `mtxPayReceiverFee`, `receiverFeeDigest`, the three `ReceiverFee*` errors and the event
    ///      `UAReceiverFeePaid`, likewise. Nothing else is mapped.
    function _r3Sel(bytes4 s) internal pure returns (bytes4) {
        if (s == bytes4(keccak256("owner()"))) return bytes4(keccak256("admin()"));
        if (s == bytes4(keccak256("pendingOwner()"))) return bytes4(keccak256("pendingAdmin()"));
        if (s == bytes4(keccak256("transferOwnership(bytes32)"))) {
            return bytes4(keccak256("transferAdmin(bytes32,bytes32)"));
        }
        if (s == bytes4(keccak256("acceptOwnership()"))) return bytes4(keccak256("acceptAdmin()"));
        if (s == bytes4(keccak256("renounceOwnership()"))) return bytes4(keccak256("renounceAdmin(bytes32)"));
        if (s == bytes4(keccak256("NotOwner(bytes32)"))) return bytes4(keccak256("NotAdmin(bytes32)"));
        if (s == bytes4(keccak256("NotPendingOwner(bytes32)"))) return bytes4(keccak256("NotPendingAdmin(bytes32)"));
        if (s == bytes4(keccak256("OwnerAccountPool(bytes32)"))) return bytes4(keccak256("AdminAccountPool(bytes32)"));
        if (s == bytes4(keccak256("OwnerHasHolders(uint8)"))) return bytes4(keccak256("AdminHasHolders(uint8)"));
        if (s == bytes4(keccak256("REGISTRY_CODEHASH()"))) return bytes4(keccak256("COMPLIANCE_REGISTRY_CODEHASH()"));
        if (s == bytes4(keccak256("RegistryCodeMismatch(address,bytes32)"))) {
            return bytes4(keccak256("ComplianceRegistryCodeMismatch(address,bytes32)"));
        }
        if (s == bytes4(keccak256("RegistryUnavailable(address)"))) {
            return bytes4(keccak256("ComplianceRegistryUnavailable(address)"));
        }
        if (s == bytes4(keccak256("RegistryGasStarved(uint256,uint256)"))) {
            return bytes4(keccak256("ComplianceRegistryGasStarved(uint256,uint256)"));
        }
        if (s == 0x0de1ca2d) return IMetaTokenV2.mtxPayWithPayeeFee.selector; // mtxPayReceiverFee
        if (s == 0x7c4fa261) return IMetaTokenV2.payeeFeeDigest.selector; // receiverFeeDigest
        if (s == bytes4(keccak256("ReceiverFeeShape()"))) return IMetaTokenV2.PayeeFeeShape.selector;
        if (s == bytes4(keccak256("ReceiverFeeExpired(uint256,uint256)"))) {
            return IMetaTokenV2.PayeeFeeExpired.selector;
        }
        if (s == bytes4(keccak256("ReceiverFeeAmount(uint256,uint256)"))) return IMetaTokenV2.PayeeFeeAmount.selector;
        return s;
    }

    /// @dev Fix3 CTR-GOV-0028 (owner 2026-11-13): d142b57c's direct admin entries whose new form takes a trailing
    ///      `chainUid_`: the old selector, the new one and the old static words before the word (0 = not such an entry).
    function _f3Words(bytes4 s) internal pure returns (bytes4 n, uint256 words) {
        if (s == bytes4(keccak256("grantRole(uint8,bytes32)"))) {
            return (bytes4(keccak256("grantRole(uint8,bytes32,bytes32)")), 2);
        }
        if (s == bytes4(keccak256("revokeRole(uint8,bytes32)"))) {
            return (bytes4(keccak256("revokeRole(uint8,bytes32,bytes32)")), 2);
        }
        if (s == bytes4(keccak256("cancelGrant(uint8,bytes32)"))) {
            return (bytes4(keccak256("cancelGrant(uint8,bytes32,bytes32)")), 2);
        }
        if (
            s
                == bytes4(
                    keccak256(
                        "setGrant(uint8,bytes32,(uint128,uint128,uint128,uint128,uint32,uint64,uint32,bool,bytes32))"
                    )
                )
        ) {
            return (
                bytes4(
                    keccak256(
                        "setGrant(uint8,bytes32,(uint128,uint128,uint128,uint128,uint32,uint64,uint32,bool,bytes32),bytes32)"
                    )
                ),
                11
            );
        }
        if (s == bytes4(keccak256("disableFeature(uint8)"))) {
            return (bytes4(keccak256("disableFeature(uint8,bytes32)")), 1);
        }
        if (s == bytes4(keccak256("enableFeature(uint8)"))) {
            return (bytes4(keccak256("enableFeature(uint8,bytes32)")), 1);
        }
        if (s == bytes4(keccak256("pqzSetVerifier(bytes32)"))) {
            return (bytes4(keccak256("pqzSetVerifier(bytes32,bytes32)")), 1);
        }
        if (s == bytes4(keccak256("pqzCancelVerifier()"))) return (bytes4(keccak256("pqzCancelVerifier(bytes32)")), 0);
        if (s == bytes4(keccak256("pqzRevokeVerifier()"))) return (bytes4(keccak256("pqzRevokeVerifier(bytes32)")), 0);
        if (s == bytes4(keccak256("setVerifierFee(uint64)"))) {
            return (bytes4(keccak256("setVerifierFee(uint64,bytes32)")), 1);
        }
        // owner 2026-11-13 (renounceRole carries the chain word too): a holder's own renounce too
        if (s == bytes4(keccak256("renounceRole(uint8)"))) {
            return (bytes4(keccak256("renounceRole(uint8,bytes32)")), 1);
        }
        // round 3zb + 3zc (CTR-GOV-0028): every direct entry of a role holder carries the chain word too (the static ones of
        // the pre-split release; its tokens had no setAllowed, setDenied, setWrapLimits or setWrapMember)
        if (s == bytes4(keccak256("mint(address,uint256)"))) {
            return (bytes4(keccak256("mint(address,uint256,bytes32)")), 2);
        }
        if (s == bytes4(keccak256("mintToUA(bytes32,uint256)"))) {
            return (bytes4(keccak256("mintToUA(bytes32,uint256,bytes32)")), 2);
        }
        if (s == bytes4(keccak256("disableWrap(address,bytes32)"))) {
            return (bytes4(keccak256("disableWrap(address,bytes32,bytes32)")), 2);
        }
        if (s == bytes4(keccak256("proposeRate(address,uint96,uint96)"))) {
            return (bytes4(keccak256("proposeRate(address,uint96,uint96,bytes32)")), 3);
        }
        if (s == bytes4(keccak256("cancelRate()"))) return (bytes4(keccak256("cancelRate(bytes32)")), 0);
        if (s == bytes4(keccak256("executeRate()"))) return (bytes4(keccak256("executeRate(bytes32)")), 0);
        if (s == bytes4(keccak256("freeze(bytes32,bytes32,bytes32)"))) {
            return (bytes4(keccak256("freeze(bytes32,bytes32,bytes32,bytes32)")), 3);
        }
        if (s == bytes4(keccak256("unfreeze(bytes32,bytes32)"))) {
            return (bytes4(keccak256("unfreeze(bytes32,bytes32,bytes32)")), 2);
        }
        if (s == bytes4(keccak256("forceTransfer(bytes32,uint256)"))) {
            return (bytes4(keccak256("forceTransfer(bytes32,uint256,bytes32)")), 2);
        }
        if (s == bytes4(keccak256("pause(bytes32,uint64)"))) {
            return (bytes4(keccak256("pause(bytes32,uint64,bytes32)")), 2);
        }
        if (s == bytes4(keccak256("unpause(bytes32)"))) return (bytes4(keccak256("unpause(bytes32,bytes32)")), 1);
        if (s == bytes4(keccak256("recordOrder(bytes32,bytes32,bytes32,bytes32,uint256,uint64)"))) {
            return (bytes4(keccak256("recordOrder(bytes32,bytes32,bytes32,bytes32,uint256,uint64,bytes32)")), 6);
        }
        if (s == bytes4(keccak256("revokeOrder(bytes32,bytes32)"))) {
            return (bytes4(keccak256("revokeOrder(bytes32,bytes32,bytes32)")), 2);
        }
        if (s == bytes4(keccak256("operatorTransfer(bytes32,bytes32,uint256,bytes32)"))) {
            return (bytes4(keccak256("operatorTransfer(bytes32,bytes32,uint256,bytes32,bytes32)")), 4);
        }
        if (s == bytes4(keccak256("setTaxRate(uint32)"))) return (bytes4(keccak256("setTaxRate(uint32,bytes32)")), 1);
        if (s == bytes4(keccak256("setTaxRecipient(bytes32)"))) {
            return (bytes4(keccak256("setTaxRecipient(bytes32,bytes32)")), 1);
        }
        if (s == bytes4(keccak256("setProofStore(uint8)"))) {
            return (bytes4(keccak256("setProofStore(uint8,bytes32)")), 1);
        }
        if (s == bytes4(keccak256("setMarket(address,address,bool)"))) {
            return (bytes4(keccak256("setMarket(address,address,bool,bytes32)")), 3);
        }
        if (s == bytes4(keccak256("setFeeSplit(uint32,address)"))) {
            return (bytes4(keccak256("setFeeSplit(uint32,address,bytes32)")), 2);
        }
        if (s == bytes4(keccak256("setExchangeTarget(address,bool)"))) {
            return (bytes4(keccak256("setExchangeTarget(address,bool,bytes32)")), 2);
        }
        if (s == bytes4(keccak256("setListedOnly(bool)"))) {
            return (bytes4(keccak256("setListedOnly(bool,bytes32)")), 1);
        }
    }

    function _r3Call(bytes memory data) internal view returns (bytes memory out) {
        out = bytes.concat(data);
        if (out.length < 4) return out;
        // CTR-GOV-0028: the entry names the token's chain word after its old static words (the bytes after them follow it)
        (bytes4 f3, uint256 w) = _f3Words(bytes4(out));
        if (f3 != 0 && out.length >= 4 + 32 * w) {
            bytes memory head = new bytes(4 + 32 * w);
            bytes memory rest = new bytes(out.length - head.length);
            for (uint256 i; i < head.length; ++i) {
                head[i] = out[i];
            }
            for (uint256 i; i < rest.length; ++i) {
                rest[i] = out[i + head.length];
            }
            out = bytes.concat(head, r3Uid, rest);
            for (uint256 i; i < 4; ++i) {
                out[i] = f3[i];
            }
            return out;
        }
        // Fable recheck-2 P3-1 (CTR-GOV-0027): the renounce names the token's chain word, `r3Uid`, its first argument (the
        // old entry took none and ignored any bytes after its selector, so they follow the word)
        if (bytes4(out) == bytes4(keccak256("renounceOwnership()"))) {
            bytes memory rest = new bytes(out.length - 4);
            for (uint256 i; i < rest.length; ++i) {
                rest[i] = out[i + 4];
            }
            out = bytes.concat(bytes4(out), r3Uid, rest);
        }
        // CTR-GOV-0027: the transfer names the token's chain word after `newAdmin` (the words after it follow the word)
        if (bytes4(out) == bytes4(keccak256("transferOwnership(bytes32)")) && out.length >= 36) {
            bytes memory head = new bytes(36);
            bytes memory rest = new bytes(out.length - 36);
            for (uint256 i; i < 36; ++i) {
                head[i] = out[i];
            }
            for (uint256 i; i < rest.length; ++i) {
                rest[i] = out[i + 36];
            }
            out = bytes.concat(head, r3Uid, rest);
        }
        bytes4 s = _r3Sel(bytes4(out));
        for (uint256 i; i < 4; ++i) {
            out[i] = s[i];
        }
    }

    function _r3Old(Run memory o) internal view {
        if (!o.ok) o.ret = _r3Call(o.ret);
        for (uint256 i; i < o.calls.length; ++i) {
            (VmSafe.AccountAccessKind k, address a, uint256 v, bytes memory d, bool r) =
                abi.decode(o.calls[i], (VmSafe.AccountAccessKind, address, uint256, bytes, bool));
            o.calls[i] = abi.encode(k, a, v, _r3Call(d), r);
        }
        for (uint256 i; i < o.logs.length; ++i) {
            if (o.logs[i].topics.length == 0) continue;
            bytes32 t = o.logs[i].topics[0];
            if (t == keccak256("OwnershipTransferStarted(bytes32,bytes32)")) {
                o.logs[i].topics[0] = keccak256("AdminTransferStarted(bytes32,bytes32)");
            } else if (t == keccak256("OwnershipTransferred(bytes32,bytes32)")) {
                o.logs[i].topics[0] = keccak256("AdminTransferred(bytes32,bytes32)");
            } else if (t == keccak256("UAReceiverFeePaid(bytes32,bytes32,address,uint256)")) {
                o.logs[i].topics[0] = IMetaTokenV2.UAPayeeFeePaid.selector;
            }
        }
    }

    /// @dev `_diff` as its own call, so a positive control can expect its assertion to fail.
    function diffWith(address token, address oldImpl, address caller, bytes calldata data) external {
        _diff(token, oldImpl, caller, data, "control");
    }

    /// @dev Every row of `token`'s kind (but `implementation()`, which answers each implementation's own address by
    ///      design), from each of `callers`.
    function _diffRows(address token, address[] memory callers) internal {
        uint8 k = _kindOf(token);
        address oldImpl = _legacyFor(token, k);
        string memory j = _kindFile(k);
        for (uint256 i;; ++i) {
            string memory p = string.concat(".rows[", vm.toString(i), "]");
            if (!vm.keyExistsJson(j, p)) break;
            string memory sig = vm.parseJsonString(j, string.concat(p, ".sig"));
            if (keccak256(bytes(sig)) == keccak256("implementation()") || _argsMoved(sig)) continue;
            bytes memory data = vm.parseJsonBytes(j, string.concat(p, ".data"));
            for (uint256 c; c < callers.length; ++c) {
                _diff(token, oldImpl, callers[c], data, sig);
            }
        }
        emit log_named_uint(string.concat("T66B-DIFF | kind ", vm.toString(k), " | calls compared"), diffed);
        emit log_named_uint(string.concat("T66B-DIFF | kind ", vm.toString(k), " | calls that succeeded"), bothOk);
    }

    /// @dev Any selector of the kind (`which`), any argument bytes.
    function _diffFuzz(address token, address caller, uint256 which, bytes memory tail) internal {
        uint8 k = _kindOf(token);
        address oldImpl = _legacyFor(token, k);
        string memory j = _kindFile(k);
        uint256 n;
        while (vm.keyExistsJson(j, string.concat(".rows[", vm.toString(n), "]"))) ++n;
        string memory p = string.concat(".rows[", vm.toString(which % n), "]");
        string memory sig = vm.parseJsonString(j, string.concat(p, ".sig"));
        vm.assume(keccak256(bytes(sig)) != keccak256("implementation()") && !_argsMoved(sig));
        bytes memory row = vm.parseJsonBytes(j, string.concat(p, ".data"));
        _diff(token, oldImpl, caller, bytes.concat(bytes4(row), tail), sig);
    }

    /// @dev The three-key model (CTR-PQZ-0038, -0040): `PqzTransferArgs` gained `uFrom` and the two openings, so d142b57c's
    ///      single-transfer entries (direct, commit-reveal, their signed forms, `transferSingleStatement`) have no selector
    ///      on the new side; they are not comparable and leave the differential. Their new forms are covered by
    ///      `test/pqz` (`PqzThreeKeys`, the OFFCHAIN and typed suites). ABS-0010: a PQZ payment and its statement gained
    ///      `auditorUA`, `auditorKeyVersion`, `auditorCheck`, a Zether one `auditorUA`, `auditorCheck`, so the entries over
    ///      `PqzMultiArgs`, `ZetherSingle` and `ZetherMulti` (direct, signed, the statements) leave it too; `test/pqz` and
    ///      `test/zether` cover their new forms.
    function _argsMoved(string memory sig) internal pure returns (bool) {
        return _contains(
            sig, "(uint64,uint256,uint256,bytes32,uint64,bytes32,bytes32,bytes16,bytes32,bytes,bytes,bytes,bytes,bytes)"
        ) || _contains(sig, "(uint64,uint256,uint256,bytes32,uint64,bytes32,uint256,bytes16,bytes32,bytes[],")
            || _contains(sig, "(uint64,uint64,uint256,bytes16,bytes32,");
    }

    function _contains(string memory sig, string memory part) internal pure returns (bool) {
        (bytes memory s, bytes memory t) = (bytes(sig), bytes(part));
        for (uint256 i; i + t.length <= s.length; ++i) {
            bool m = true;
            for (uint256 j; j < t.length && m; ++j) {
                m = s[i + j] == t[j];
            }
            if (m) return true;
        }
        return false;
    }

    /// @dev The index of the row of `token`'s kind whose signature starts with `name`.
    function _rowOf(address token, string memory name) internal view returns (uint256 i) {
        string memory j = _kindFile(_kindOf(token));
        while (!_contains(
                string.concat(";", vm.parseJsonString(j, string.concat(".rows[", vm.toString(i), "].sig"))),
                string.concat(";", name)
            )) ++i;
    }

    /// @dev The two single-transfer selectors `PqzTransferArgs`'s new fields moved (CTR-PQZ-0040) and, with them, the two
    ///      multi-recipient ones the three auditor fields moved, and the three Zether payments `auditorUA`, `auditorCheck`
    ///      moved (ABS-0010), old -> new; any other as is.
    function _argsMovedSel(bytes4 s) internal pure returns (bytes4) {
        if (s == 0xc92100fe) return 0x2edeb298; // mtxConfidentialTransferSingle
        if (s == 0x240ecea3) return 0x4479c18c; // mtxConfidentialTransferSingleCompact
        if (s == 0xc62c8a3a) return 0x94d32360; // PQZ mtxConfidentialTransfer
        if (s == 0x46066652) return 0xfd98acef; // PQZ mtxConfidentialTransferCompact
        if (s == 0x42459440) return 0x1a5670a0; // Zether mtxConfidentialTransfer
        if (s == 0x3624c406) return 0xd7701f04; // Zether mtxConfidentialTransferCompact
        if (s == 0x923dc4c9) return 0x34ad43e9; // Zether mtxConfidentialTransferSingle
        return s;
    }

    function _zetherKind(uint8 k) internal pure returns (bool) {
        return k == 2 || k == 3 || k == 10 || k == 11;
    }

    function _pqzKind(uint8 k) internal pure returns (bool) {
        return k == 4 || k == 5 || k == 12 || k == 13;
    }

    /// @dev The DEX has no `kind()`: `type(uint8).max` names it.
    function _kindOf(address token) internal view virtual returns (uint8) {
        return ILive(token).kind();
    }
}
