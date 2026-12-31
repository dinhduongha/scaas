// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IMetaTx} from "../../../src/metatx/IMetaTx.sol";
import {ITokenModules} from "../../../src/metatx/ITokenModule.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {IPqzPoolTax} from "../../../src/pqz/pool/IPqzPoolTax.sol";
import {IPqzSecondAuditor, IPqzSecondAuditorTax} from "../../../src/pqz/IPqzSecondAuditor.sol";
import {
    PqzPoolDigest,
    PqzPoolLink,
    PqzPoolLinkOpen,
    PqzPoolOutput,
    PqzPoolWithdraw,
    PqzPoolWithdrawStepA,
    PqzPoolWithdrawStepB
} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {PqzCt} from "../../../src/pqz/PqzCt.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {nid} from "../../helpers/Ids.sol";
import {PqzPoolAssocBase} from "./PqzPoolAssoc.t.sol";

/// @notice pqz-pool L2 Task 22 (PQP-0124): the relay paths and allow-lists of the pool's entries as one table, both ways: the
///         table against `selector_audit/<Contract>.json` and against each face's ABI artifact; step 1's direct overload the
///         one pool selector on `mtxSelectors()`; no pool entry batchable (`MtxNotBatchable`); the unsigned entries and
///         `poolExclude` off the generic self-call (`MtxSelectorNotAllowed`); no undeclared selector reaching the pool on a
///         face or on its `<Kind>O`; a bound `relayer` the only sender of the four entries that carry one. UNAUDITED.
contract PqzPoolRelayTest is PqzPoolAssocBase {
    string internal constant PIN = "test/vectors/selector_audit";
    string internal constant OPEN_NOTE =
        "PERMISSIONLESS(a proof of the note's spend secret, or of the recorded obligation; ctx binds every payee)";
    string internal constant OPEN_OBLIGATION =
        "PERMISSIONLESS(a proof of the recorded obligation; ctx binds every payee)";
    string internal constant OPEN_CREDIT =
        "PERMISSIONLESS(a proof over the step-1 credit; the leaf is a function of state)";
    uint256 internal constant KEY = 0xA11CE5;
    uint64 internal constant FEEL = 3;
    uint64 internal constant FEEB = 7;

    struct PoolAuditRow {
        string sig;
        string class;
        string error;
    }

    uint256 internal salt_;

    // ------------------------------------------------------------------ PQP-0124's table

    /// The pool's write entries (PQP-0124's rows), their `selector_audit/` class; `poolExclude` (index 13) and the
    /// taxed steps B (indices 14 and 15, PPX-0040, SAU-0039) on kinds 12, 13 only.
    function _writes() internal pure returns (string[16] memory n, string[16] memory c) {
        n = [
            "mtxPoolDepositHidden",
            "mtxPoolDepositComplete",
            "mtxPoolWithdraw",
            "mtxPoolWithdrawHidden",
            "mtxPoolWithdrawStepA",
            "mtxPoolWithdrawStepB",
            "mtxPoolLink",
            "mtxPoolRagequit",
            "mtxPoolDepositPublic",
            "mtxPoolPostAspRoot",
            "mtxPoolWithdrawHiddenSecondAuditor",
            "mtxPoolWithdrawStepASecondAuditor",
            "mtxPoolWithdrawStepBSecondAuditor",
            "poolExclude",
            "mtxPoolPayWithTax",
            "mtxPoolPayWithTaxSecondAuditor"
        ];
        c = [
            "SIGNED",
            OPEN_CREDIT,
            OPEN_NOTE,
            OPEN_NOTE,
            OPEN_NOTE,
            OPEN_NOTE,
            OPEN_NOTE,
            "SIGNED",
            "SIGNED",
            "SIGNED",
            OPEN_NOTE,
            OPEN_NOTE,
            OPEN_NOTE,
            "BIT(5)",
            OPEN_OBLIGATION,
            OPEN_OBLIGATION
        ];
    }

    /// The pool's views on every PQZ kind (PQP-0042's, PQP-0061's statement views, the configuration's); the last
    /// four, the taxed payment's without and with a second auditor, on 12 and 13 only.
    function _views() internal pure returns (string[42] memory) {
        return [
            "poolOn",
            "poolPsid",
            "poolSink",
            "poolConfig",
            "poolConstant",
            "poolAssocStep",
            "poolWithdrawForm",
            "poolDepositHiddenStatement",
            "poolNoteInStatement",
            "poolWithdrawStatement",
            "poolWithdrawHiddenStatement",
            "poolStepAStatement",
            "poolStepBStatement",
            "poolLinkStatement",
            "poolRagequitStatement",
            "poolRoots",
            "poolLeaves",
            "poolNextIndex",
            "poolReservedLeaves",
            "poolNullifier",
            "poolStepA",
            "poolLink",
            "poolDeposit",
            "poolDepositCount",
            "poolDepositAt",
            "poolDeliveries",
            "poolDeliveryCount",
            "poolAssocRoots",
            "poolAspRoots",
            "poolDeposits",
            "poolCompletions",
            "poolSpends",
            "poolSecondAuditorSpends",
            "poolStepASecondAuditor",
            "poolSecondAuditorPsid",
            "poolWithdrawHiddenSecondAuditorStatement",
            "poolStepASecondAuditorStatement",
            "poolStepBSecondAuditorStatement",
            "poolPayWithTaxStatement",
            "poolTaxPsid",
            "poolPayWithTaxSecondAuditorStatement",
            "poolTaxSecondAuditorPsid"
        ];
    }

    /// How many entries of `name` a face of a regulated kind (`reg`) or not declares: the write table's (step 1 two
    /// overloads, `poolExclude` and the taxed steps B on 12 / 13), else the views' (`poolDepositCount` two overloads); 0 for a name in neither.
    function _want(string memory name, bool reg) internal pure returns (uint256) {
        (string[16] memory n,) = _writes();
        for (uint256 k; k < 16; ++k) {
            if (_eq(n[k], name)) return k == 0 ? 2 : k >= 13 ? (reg ? 1 : 0) : 1;
        }
        string[42] memory v = _views();
        uint256 r;
        for (uint256 k; k < 42; ++k) {
            if (_eq(v[k], name)) r = k >= 38 && !reg ? 0 : _eq(name, "poolDepositCount") ? 2 : 1;
        }
        return r;
    }

    function _faces() internal pure returns (string[4] memory) {
        return ["NormalPqzToken", "WrappedPqzToken", "NormalPqzRegulatedToken", "WrappedPqzRegulatedToken"];
    }

    // ------------------------------------------------------------------ the table both ways

    /// Every pool row of each PQZ face's `selector_audit/` file is a row of PQP-0124's table in its class (`poolExclude` with
    /// `MissingRole(uint8,bytes32)`), each table row there as often as the face declares it; the face's pool writes are the
    /// table's and no other (a selector on the face and not in the table fails, and the reverse).
    function test_table_matchesSelectorAudit_bothWays() public view {
        (string[16] memory n, string[16] memory c) = _writes();
        string[4] memory f = _faces();
        for (uint256 i; i < 4; ++i) {
            bool reg = i >= 2;
            PoolAuditRow[] memory rows = _pin(f[i]);
            uint256[16] memory seen;
            for (uint256 r; r < rows.length; ++r) {
                string memory name = vm.split(rows[r].sig, "(")[0];
                if (!_pool(name)) continue;
                uint256 k = _idx(n, name);
                assertLt(k, 16, string.concat(f[i], ": an audit row outside PQP-0124's table: ", name));
                assertEq(rows[r].class, c[k], string.concat(f[i], ": ", name));
                if (k == 13) assertEq(rows[r].error, "MissingRole(uint8,bytes32)", f[i]);
                ++seen[k];
            }
            uint256[16] memory face;
            string[] memory sigs = vm.parseJsonKeys(_art(f[i]), ".methodIdentifiers");
            for (uint256 s; s < sigs.length; ++s) {
                string memory name = vm.split(sigs[s], "(")[0];
                uint256 k = _idx(n, name);
                if (k < 16) {
                    ++face[k];
                } else if (_pool(name)) {
                    assertGt(_want(name, reg), 0, string.concat(f[i], ": a pool entry in no table: ", name));
                }
            }
            for (uint256 k; k < 16; ++k) {
                assertEq(seen[k], _want(n[k], reg), string.concat(f[i], ": audit rows of ", n[k]));
                assertEq(face[k], seen[k], string.concat(f[i], ": the face's entries of ", n[k]));
            }
        }
    }

    /// The per-kind table: every pool entry and view declared on each of the four kinds, `poolExclude` and the taxed payment's
    /// five on 12 and 13 only;
    /// each face's ABI artifact against it, both ways (names and overload counts).
    function test_everyEntryDeclaredOnItsKinds() public view {
        for (uint256 i; i < 4; ++i) {
            this.declaredOn(i);
        }
    }

    /// `test_everyEntryDeclaredOnItsKinds`'s check of face `i`, in a frame of its own (memory freed per face).
    function declaredOn(uint256 i) external view {
        (string[16] memory n,) = _writes();
        string[42] memory v = _views();
        string memory f = _faces()[i];
        bool reg = i >= 2;
        string[] memory names = _poolNames(vm.parseJsonKeys(_art(f), ".methodIdentifiers"));
        for (uint256 s; s < names.length; ++s) {
            assertGt(_want(names[s], reg), 0, string.concat(f, ": undeclared on its kind: ", names[s]));
            assertEq(_count(names, names[s]), _want(names[s], reg), string.concat(f, ": ", names[s]));
        }
        uint256 want;
        for (uint256 k; k < 16; ++k) {
            want += _want(n[k], reg);
            if (_want(n[k], reg) != 0) assertGt(_count(names, n[k]), 0, string.concat(f, ": missing ", n[k]));
        }
        for (uint256 k; k < 42; ++k) {
            want += _want(v[k], reg);
            if (_want(v[k], reg) != 0) assertGt(_count(names, v[k]), 0, string.concat(f, ": missing ", v[k]));
        }
        assertEq(names.length, want, string.concat(f, ": the pool's declared entries"));
    }

    /// The names of the pool's entries among an artifact's signatures, one per signature (overloads repeat).
    function _poolNames(string[] memory sigs) internal pure returns (string[] memory r) {
        r = new string[](sigs.length);
        uint256 n;
        for (uint256 s; s < sigs.length; ++s) {
            string memory name = vm.split(sigs[s], "(")[0];
            if (_pool(name)) r[n++] = name;
        }
        assembly ("memory-safe") {
            mstore(r, n)
        }
    }

    // ------------------------------------------------------------------ the allow-lists and the batch

    /// On each kind, step 1's direct overload is the one pool selector on `mtxSelectors()` (as op 1's).
    function test_onlyStep1DirectOverload_onMtxSelectors() public {
        address[4] memory t = _four();
        bytes4[] memory pool = _poolWriteSelectors(_faces()[2]);
        for (uint256 i; i < 4; ++i) {
            (bytes4[] memory s,,) = NormalPqzToken(t[i]).mtxSelectors();
            uint256 hits;
            for (uint256 j; j < s.length; ++j) {
                for (uint256 k; k < pool.length; ++k) {
                    if (s[j] != pool[k]) continue;
                    ++hits;
                    assertEq(s[j], IPqzPool.mtxPoolDepositHidden.selector, _faces()[i]);
                }
            }
            assertEq(hits, 1, _faces()[i]);
        }
    }

    /// `poolExclude` is on no list: not on `mtxSelectors()` of kinds 12, 13, and a generic signed envelope carrying it is
    /// `MtxSelectorNotAllowed` (the router's `mtxPqzPoolExclude` is its relay path, CTR-GOV-0034); the control, a listed
    /// selector under the same envelope, passes the allowlist.
    function test_poolExclude_onNoList() public {
        address[4] memory t = _four();
        bytes4 sel = IPqzPool.poolExclude.selector;
        for (uint256 i = 2; i < 4; ++i) {
            (bytes4[] memory s,,) = NormalPqzToken(t[i]).mtxSelectors();
            for (uint256 j; j < s.length; ++j) {
                assertTrue(s[j] != sel, _faces()[i]);
            }
            bytes memory data =
                abi.encodeCall(IPqzPool.poolExclude, (0, REF, new PqzPoolDigest[](0), EnvKit.codeUidOf(t[i])));
            _refusedGeneric(t[i], data, abi.encodeWithSelector(IMetaTx.MtxSelectorNotAllowed.selector, sel));
        }
    }

    /// Every pool write of each face in a `mtxBatch` item is `MtxNotBatchable` (PQP-0124), before any signature is read.
    function test_noPoolSelector_batchable() public {
        address[4] memory t = _four();
        for (uint256 i; i < 4; ++i) {
            bytes4[] memory pool = _poolWriteSelectors(_faces()[i]);
            for (uint256 k; k < pool.length; ++k) {
                MetaTxLib.UAMetaTransaction[] memory ms = new MetaTxLib.UAMetaTransaction[](1);
                ms[0] = _u(abi.encodePacked(pool[k]), 0);
                IUARegistry.UASig[] memory sigs = new IUARegistry.UASig[](1);
                vm.expectRevert(abi.encodeWithSelector(IMetaTx.MtxNotBatchable.selector, pool[k]));
                NormalPqzToken(t[i]).mtxBatch(ms, sigs);
            }
        }
    }

    /// The nine unsigned entries (eleven on 12 and 13) are off the generic self-call: a signed envelope carrying one is `MtxSelectorNotAllowed`
    /// (no envelope signer published beside an anonymous spend).
    function test_unsignedEntries_notReachableByGenericSelfCall() public {
        address[4] memory t = _four();
        bytes4[11] memory open = [
            IPqzPool.mtxPoolDepositComplete.selector,
            IPqzPool.mtxPoolWithdraw.selector,
            IPqzPool.mtxPoolWithdrawHidden.selector,
            IPqzPool.mtxPoolWithdrawStepA.selector,
            IPqzPool.mtxPoolWithdrawStepB.selector,
            IPqzPool.mtxPoolLink.selector,
            IPqzSecondAuditor.mtxPoolWithdrawHiddenSecondAuditor.selector,
            IPqzSecondAuditor.mtxPoolWithdrawStepASecondAuditor.selector,
            IPqzSecondAuditor.mtxPoolWithdrawStepBSecondAuditor.selector,
            IPqzPoolTax.mtxPoolPayWithTax.selector,
            IPqzSecondAuditorTax.mtxPoolPayWithTaxSecondAuditor.selector
        ];
        for (uint256 i; i < 4; ++i) {
            for (uint256 k; k < (i < 2 ? 9 : 11); ++k) {
                _refusedGeneric(
                    t[i],
                    abi.encodePacked(open[k], new bytes(64)),
                    abi.encodeWithSelector(IMetaTx.MtxSelectorNotAllowed.selector, open[k])
                );
            }
        }
    }

    /// An undeclared selector reverts on each face and on its `<Kind>O` called directly (no fallback routing, ARCH-POS-0029);
    /// so does `poolExclude` on kinds 4 and 5, whose faces and O do not declare it.
    function test_noUndeclaredSelectorReachesPool() public {
        address[4] memory t = _four();
        bytes memory ex = abi.encodeCall(IPqzPool.poolExclude, (0, REF, new PqzPoolDigest[](0), bytes32(0)));
        for (uint256 i; i < 4; ++i) {
            address[] memory ms = ITokenModules(t[i]).modules();
            address o = ms[ms.length - 1];
            for (uint256 j; j < 2; ++j) {
                address a = j == 0 ? t[i] : o;
                (bool ok,) = a.call(abi.encodeWithSelector(bytes4(0xdeadbeef), uint256(1)));
                assertFalse(ok, _faces()[i]);
                (ok,) = a.call(abi.encodeWithSignature("poolDeliver(uint64)", uint64(0)));
                assertFalse(ok, _faces()[i]);
                if (i < 2) {
                    (ok,) = a.call(ex);
                    assertFalse(ok, string.concat(_faces()[i], ": poolExclude"));
                }
            }
        }
    }

    // ------------------------------------------------------------------ a bound relayer

    /// With `relayer ≠ 0` the withdraw, step A, the link and step B take that sender only: another is `PoolNotRelayer()`
    /// (nothing consumed), the named relayer lands each (an `OFFCHAIN` link token).
    function test_boundRelayer_isMsgSender() public {
        address R = address(0x5E1A);
        address other = address(0x07E5);
        address t = _make(V(4, true, 0, ALL, false, true, true));
        _landPub(t, _pub(t, D1, 0, 5001));
        _landPub(t, _pub(t, D1, 0, 5002));
        // the withdraw (with the link)
        PqzPoolWithdraw memory w = _w(t, 5010);
        (w.linkCommit, w.feeL, w.relayer) = (_c(5015), FEEL, R);
        IPqzToken.PqzSignedVerdict memory v = _poolVerdict(t, IPqzPool(t).poolWithdrawStatement(w), P);
        vm.prank(other);
        vm.expectRevert(IPqzPool.PoolNotRelayer.selector);
        IPqzPool(t).mtxPoolWithdraw(w, P, v);
        vm.prank(R);
        IPqzPool(t).mtxPoolWithdraw(w, P, v);
        // step A
        PqzPoolWithdrawStepA memory a;
        (a.chainUid, a.token, a.root) = (EnvKit.codeUidOf(t), t, _root(t));
        (a.nullifier, a.changeLeaf, a.salt) = (_c(5030), _c(5031), bytes16(uint128(5030)));
        (a.recipient, a.cw, a.wMemo) = (bob, _c(5032), bytes8(uint64(5030)));
        (a.fee, a.feeRecipient, a.feeB, a.relayer) = (WFEE, _feeTo(), FEEB, R);
        (a.linkCommit, a.feeL, a.validUntilBlock) = (_c(5035), FEEL, uint64(_vub()));
        v = _poolVerdict(t, IPqzPool(t).poolStepAStatement(a), P);
        vm.prank(other);
        vm.expectRevert(IPqzPool.PoolNotRelayer.selector);
        IPqzPool(t).mtxPoolWithdrawStepA(a, P, v);
        vm.prank(R);
        IPqzPool(t).mtxPoolWithdrawStepA(a, P, v);
        // the link of step A
        PqzPoolLink memory k = PqzPoolLink(PqzCt.packMem(_blob(5040, PqzCt.PK)), PqzCt.packMem(_blob(5041, PqzCt.V)));
        PqzPoolLinkOpen memory o;
        (o.chainUid, o.token, o.nullifier, o.linkHash) = (EnvKit.codeUidOf(t), t, a.nullifier, keccak256(abi.encode(k)));
        (o.relayer, o.feeRecipient, o.validUntilBlock) = (R, nid(address(0xFEE1)), uint64(_vub()));
        v = _poolVerdict(t, IPqzPool(t).poolLinkStatement(o, k), P);
        vm.prank(other);
        vm.expectRevert(IPqzPool.PoolNotRelayer.selector);
        IPqzPool(t).mtxPoolLink(o, k, P, v);
        vm.prank(R);
        IPqzPool(t).mtxPoolLink(o, k, P, v);
        // step B
        PqzPoolWithdrawStepB memory b;
        (b.chainUid, b.token, b.nullifier) = (EnvKit.codeUidOf(t), t, a.nullifier);
        (b.relayer, b.feeRecipient, b.validUntilBlock) = (R, _feeTo(), uint64(_vub()));
        PqzPoolOutput memory out = _outR(5050, true).o;
        v = _poolVerdict(t, IPqzPool(t).poolStepBStatement(b, out), P);
        vm.prank(other);
        vm.expectRevert(IPqzPool.PoolNotRelayer.selector);
        IPqzPool(t).mtxPoolWithdrawStepB(b, out, P, v);
        vm.prank(R);
        IPqzPool(t).mtxPoolWithdrawStepB(b, out, P, v);
    }

    // ------------------------------------------------------------------ helpers

    /// A pool token of each PQZ kind (4, 5, 12, 13), `PRECOMPILE`, `ALL`.
    function _four() internal returns (address[4] memory t) {
        _releaseWrapped();
        for (uint256 i; i < 4; ++i) {
            bool wrapped = i % 2 == 1;
            bool regulated = i >= 2;
            IFactoryToken.TokenConfig memory c = regulated ? _regCfg() : _cfg(MAX_SHIELDED);
            if (wrapped) {
                c.features = (1 << GovernanceBits.PAYABLE) | (regulated ? c.features & ~uint256(0x1F) : 0);
                (c.lockedFeatures, c.roles.minter) = (0, 0);
                c.legs = new IFactoryToken.Leg[](1);
                c.legs[0] = IFactoryToken.Leg(address(usd), 1, 1);
            }
            IFactoryToken.PqzPoolConfig memory p;
            (p.mode, p.maxFee) = (1, MAX_FEE);
            p.denominations = new uint64[](0);
            c.conf.pqzPool = p;
            IOpenFactory.TokenKind k = regulated
                ? (wrapped ? IOpenFactory.TokenKind.WRAPPED_PQZ_REGULATED : IOpenFactory.TokenKind.NORMAL_PQZ_REGULATED)
                : (wrapped ? IOpenFactory.TokenKind.WRAPPED_PQZ : IOpenFactory.TokenKind.NORMAL_PQZ);
            t[i] = factory.createToken(k, 1, abi.encode(c), keccak256(abi.encode("relay", ++salt_)));
            assertTrue(IPqzPool(t[i]).poolOn(), _faces()[i]);
        }
    }

    /// The generic envelope of `KEY`'s native id carrying `data` (fee 0, open relayer), signed.
    function _u(bytes memory data, uint256 nonce) internal view returns (MetaTxLib.UAMetaTransaction memory) {
        return MetaTxLib.UAMetaTransaction(
            MetaTxLib.pad(vm.addr(KEY)), data, 0, nonce, block.timestamp + 1 hours, 0, address(0), 0, address(0)
        );
    }

    function _refusedGeneric(address t, bytes memory data, bytes memory err) internal {
        MetaTxLib.UAMetaTransaction memory m = _u(data, 0);
        (uint8 pv, bytes32 r, bytes32 s) = vm.sign(KEY, NormalPqzToken(t).mtxDigest(m));
        IUARegistry.UASig memory a;
        a.signature = abi.encodePacked(r, s, pv);
        vm.expectRevert(err);
        NormalPqzToken(t).mtxExecute(m, a);
    }

    /// The selectors of the face's pool writes (`mtxPool*`, `poolExclude`), from its ABI artifact.
    function _poolWriteSelectors(string memory face) internal view returns (bytes4[] memory r) {
        string[] memory sigs = vm.parseJsonKeys(_art(face), ".methodIdentifiers");
        r = new bytes4[](sigs.length);
        uint256 n;
        for (uint256 s; s < sigs.length; ++s) {
            string memory name = vm.split(sigs[s], "(")[0];
            if (!_startsWith(name, "mtxPool") && !_eq(name, "poolExclude")) continue;
            r[n++] = bytes4(keccak256(bytes(sigs[s])));
        }
        assembly ("memory-safe") {
            mstore(r, n)
        }
    }

    function _art(string memory f) internal view returns (string memory) {
        return vm.readFile(
            string.concat(vm.projectRoot(), "/", vm.envOr("FOUNDRY_OUT", string("out")), "/", f, ".sol/", f, ".json")
        );
    }

    function _pin(string memory name) internal view returns (PoolAuditRow[] memory) {
        return abi.decode(
            vm.parseJsonTypeArray(
                vm.readFile(string.concat(vm.projectRoot(), "/", PIN, "/", name, ".json")),
                string.concat(".", name),
                "PoolAuditRow(string sig,string class,string error)"
            ),
            (PoolAuditRow[])
        );
    }

    function _pool(string memory name) internal pure returns (bool) {
        return _startsWith(name, "pool") || _startsWith(name, "mtxPool");
    }

    function _idx(string[16] memory n, string memory name) internal pure returns (uint256 k) {
        while (k < 16 && !_eq(n[k], name)) {
            ++k;
        }
    }

    function _count(string[] memory names, string memory name) internal pure returns (uint256 c) {
        for (uint256 s; s < names.length; ++s) {
            if (_eq(names[s], name)) ++c;
        }
    }

    function _eq(string memory a, string memory b) internal pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }

    function _startsWith(string memory s, string memory p) internal pure returns (bool) {
        bytes memory a = bytes(s);
        bytes memory b = bytes(p);
        if (a.length < b.length) return false;
        for (uint256 i; i < b.length; ++i) {
            if (a[i] != b[i]) return false;
        }
        return true;
    }
}
