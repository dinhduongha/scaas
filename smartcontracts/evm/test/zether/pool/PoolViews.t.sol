// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IMetaTx} from "../../../src/metatx/IMetaTx.sol";
import {IUALedger} from "../../../src/metatx/IUALedger.sol";
import {UAMetaTxBase} from "../../../src/metatx/UAMetaTxBase.sol";
import {MetaTokenBase} from "../../../src/metatx/MetaTokenBase.sol";
import {ITokenModules} from "../../../src/metatx/ITokenModule.sol";
import {IZetherToken} from "../../../src/zether/IZetherToken.sol";
import {IZetherPool} from "../../../src/zether/pool/IZetherPool.sol";
import {ZetherPoolTypes} from "../../../src/zether/pool/ZetherPoolTypes.sol";
import {UACall} from "../../ua/UACall.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {PoolExcludeBase} from "./harness/PoolExcludeFixture.t.sol";
import {PoolHiddenBase} from "./harness/PoolHiddenFixture.t.sol";
import {PoolTaxEntryBase} from "./harness/PoolTaxEntryFixture.t.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {IZetherPoolTax} from "../../../src/zether/pool/IZetherPoolTax.sol";
import {IZetherPoolVerifier} from "../../../src/zether/pool/IZetherPoolVerifier.sol";
import {ZetherPoolLib} from "../../../src/zether/pool/ZetherPoolLib.sol";

/// @notice The pool's declared surface, per kind (ZAP-0066, ZAP-0084): the table of every entry and view of §5 and
///         ZAP-0066 with the kinds that carry it, read both ways against each face's ABI.
abstract contract PoolSurface {
    string[4] faces =
        ["NormalZetherToken", "WrappedZetherToken", "NormalZetherRegulatedToken", "WrappedZetherRegulatedToken"];

    /// The four kinds: §5's entries and ZAP-0066's views.
    function _common() internal pure returns (string[29] memory) {
        return [
            "mtxPoolDepositHidden",
            "mtxPoolDepositPublic",
            "mtxPoolWithdraw",
            "mtxPoolWithdrawHidden",
            "mtxPoolRagequit",
            "mtxPoolSetAspRoot",
            "poolOn",
            "poolConfig",
            "poolSink",
            "poolId",
            "poolLeaves",
            "poolNextIndex",
            "poolRoots",
            "poolNullifier",
            "poolDeposit",
            "poolNonce",
            "poolDeliveries",
            "poolAuditorLink",
            "poolCredit",
            "poolDeposits",
            "poolSpends",
            "poolAspRoots",
            "poolDepositCount",
            "poolDeliveryCount",
            // with a second auditor (SAU-0030, SAU-0038, SAU-0039)
            "mtxPoolWithdrawHiddenSecondAuditor",
            "poolWithdrawHiddenSecondAuditorStatement",
            "poolCreditSecondAuditor",
            "poolCreditSecondAuditorSpends",
            // ZAP-0066's `CHAIN_DERIVED` view and ZAP-0025's entry: kinds 10, 11 only (below)
            ""
        ];
    }

    /// Kinds 10 and 11 only.
    function _regOnly() internal pure returns (string[9] memory) {
        return [
            "poolExclude",
            "poolAssocRoots",
            "mtxPoolPayWithTax",
            "poolTaxedSpends",
            "poolTaxed",
            // with a second auditor (SAU-0030, SAU-0038, SAU-0039)
            "mtxPoolPayWithTaxSecondAuditor",
            "poolPayWithTaxSecondAuditorStatement",
            "poolTaxedSecondAuditor",
            "poolTaxedSecondAuditorSpends"
        ];
    }

    /// Whether `name` is in the table for a face (`regulated`: kinds 10, 11).
    function _inTable(string memory name, bool regulated) internal pure returns (bool) {
        bytes32 h = keccak256(bytes(name));
        string[29] memory c = _common();
        for (uint256 i; i < c.length; ++i) {
            if (bytes(c[i]).length != 0 && keccak256(bytes(c[i])) == h) return true;
        }
        string[9] memory r = _regOnly();
        for (uint256 i; i < r.length && regulated; ++i) {
            if (keccak256(bytes(r[i])) == h) return true;
        }
        return false;
    }

    function _tableCount(bool regulated) internal pure returns (uint256 n) {
        string[29] memory c = _common();
        for (uint256 i; i < c.length; ++i) {
            if (bytes(c[i]).length != 0) ++n;
        }
        if (regulated) n += _regOnly().length;
    }
}

/// @notice zether-pool L2 Task 26 (anonymity contract spec ZAP-0066, ZAP-0084, ZAP-0056's ordered pages): the declared
///         surface per kind, both ways; no fallback reaches the pool; no pool selector on an allow-list; the ordered
///         pages after a mixed history (deposits, an exclusion, a ragequit, a withdraw) and their bound. UNAUDITED.
contract PoolViewsTest is PoolExcludeBase, PoolSurface {
    uint256 constant SA_PK = 0x5A5A;
    bytes32 constant REF = bytes32(uint256(0x5EF));

    function setUp() public {
        _excludeScenario();
        _exLoad();
    }

    /// The selectors of `face`'s ABI whose name starts `pool` or `mtxPool`, by name.
    function _poolNames(string memory face) internal view returns (string[] memory out) {
        string memory j = vm.readFile(
            string.concat(
                vm.projectRoot(), "/", vm.envOr("FOUNDRY_OUT", string("out")), "/", face, ".sol/", face, ".json"
            )
        );
        string[] memory sigs = vm.parseJsonKeys(j, ".methodIdentifiers");
        uint256 n;
        out = new string[](sigs.length);
        for (uint256 i; i < sigs.length; ++i) {
            string memory name = vm.split(sigs[i], "(")[0];
            if (_starts(name, "pool") || _starts(name, "mtxPool")) out[n++] = name;
        }
        assembly ("memory-safe") {
            mstore(out, n)
        }
    }

    function _starts(string memory s, string memory p) internal pure returns (bool) {
        bytes memory a = bytes(s);
        bytes memory b = bytes(p);
        if (a.length < b.length) return false;
        for (uint256 i; i < b.length; ++i) {
            if (a[i] != b[i]) return false;
        }
        return true;
    }

    // ------------------------------------------------------------------ the declared surface (ZAP-0066, ZAP-0084)

    /// Each face's pool selectors against the per-kind table, both ways: every ABI entry in the table for its kind (a
    /// selector the table does not name fails), every table row in the ABI, once.
    function test_everyEntryDeclaredOnItsKinds() public view {
        for (uint256 f; f < faces.length; ++f) {
            bool regulated = f >= 2;
            string[] memory got = _poolNames(faces[f]);
            for (uint256 i; i < got.length; ++i) {
                assertTrue(_inTable(got[i], regulated), string.concat(faces[f], ": not in the table: ", got[i]));
                for (uint256 k; k < i; ++k) {
                    assertTrue(
                        keccak256(bytes(got[k])) != keccak256(bytes(got[i])),
                        string.concat(faces[f], ": twice: ", got[i])
                    );
                }
            }
            assertEq(got.length, _tableCount(regulated), string.concat(faces[f], ": every table row declared"));
        }
    }

    /// Kinds 2 and 3 declare neither `poolExclude` nor `poolAssocRoots`, and a call to either selector on a kind-2 token
    /// reverts as an undeclared one (no data); on kind 10 both answer (the control).
    function test_plainFaces_haveNoPoolExclude() public {
        for (uint256 f; f < 2; ++f) {
            string[] memory got = _poolNames(faces[f]);
            for (uint256 i; i < got.length; ++i) {
                assertTrue(keccak256(bytes(got[i])) != keccak256("poolExclude"), faces[f]);
                assertTrue(keccak256(bytes(got[i])) != keccak256("poolAssocRoots"), faces[f]);
            }
        }
        bytes32[32] memory s;
        bytes memory ex = abi.encodeCall(IZetherPool.poolExclude, (bytes32(uint256(1)), REF, s, bytes32(0)));
        bytes memory roots = abi.encodeCall(IZetherPool.poolAssocRoots, ());
        (bool ok, bytes memory ret) = wtok[0].call(ex);
        assertFalse(ok);
        assertEq(ret.length, 0, "kind 2: poolExclude undeclared");
        (ok, ret) = wtok[0].call(roots);
        assertFalse(ok);
        assertEq(ret.length, 0, "kind 2: poolAssocRoots undeclared");
        (ok,) = xtok.call(roots);
        assertTrue(ok, "kind 10 answers poolAssocRoots");
        vm.prank(issuer);
        (ok, ret) =
            xtok.call(abi.encodeCall(IZetherPool.poolExclude, (bytes32(uint256(1)), REF, s, EnvKit.codeUidOf(xtok))));
        assertFalse(ok);
        assertEq(ret, abi.encodeWithSelector(IZetherPool.LabelUnknown.selector), "kind 10 runs poolExclude");
    }

    /// An undeclared selector reverts on the face (kinds 2 and 10) and on each module, the pool's `O` included, called
    /// directly; a declared pool view called on `O` directly is `NotDelegated` (the control: the module answers).
    function test_noFallbackReachesPool() public {
        bytes memory bogus = abi.encodeWithSelector(bytes4(keccak256("poolBogus(uint32,uint32)")), 0, 1);
        address[2] memory ts = [wtok[0], xtok];
        for (uint256 t; t < 2; ++t) {
            (bool ok, bytes memory ret) = ts[t].call(bogus);
            assertFalse(ok);
            assertEq(ret.length, 0, "the face");
            address[] memory ms = ITokenModules(ts[t]).modules();
            for (uint256 m; m < ms.length; ++m) {
                (ok, ret) = ms[m].call(bogus);
                assertFalse(ok, "a module");
                assertEq(ret.length, 0, "a module");
            }
            address o = ms[ms.length - 1];
            (ok, ret) = o.call(abi.encodeCall(IZetherPool.poolOn, ()));
            assertFalse(ok);
            assertEq(ret, abi.encodeWithSelector(MetaTokenBase.NotDelegated.selector), "O answers its own entry");
        }
    }

    /// No pool selector on `mtxSelectors()` (the three lists) nor on `_uaAllowed` (the UA path refuses each
    /// `MtxSelectorNotAllowed`), on kinds 2 and 10 (R2-X-7); the probe's control: `mtxRollOver` (on the list) is not refused so.
    function test_noPoolSelectorOnAllowLists() public {
        address[2] memory ts = [wtok[0], xtok];
        for (uint256 t; t < 2; ++t) {
            (bytes4[] memory s, uint8[] memory c, uint8[] memory a) = IMetaTx(ts[t]).mtxSelectors();
            assertEq(s.length, c.length);
            assertEq(s.length, a.length);
            string[] memory names = _poolNames(faces[t == 0 ? 0 : 2]);
            bytes4[] memory pool = _selectorsOf(faces[t == 0 ? 0 : 2], names);
            for (uint256 i; i < pool.length; ++i) {
                for (uint256 k; k < s.length; ++k) {
                    assertTrue(s[k] != pool[i], string.concat("on mtxSelectors: ", names[i]));
                }
                assertEq(_uaProbe(ts[t], pool[i]), IMetaTx.MtxSelectorNotAllowed.selector, names[i]);
            }
            assertTrue(
                _uaProbe(ts[t], IZetherToken.mtxRollOver.selector) != IMetaTx.MtxSelectorNotAllowed.selector, "control"
            );
        }
    }

    function _selectorsOf(string memory face, string[] memory names) internal view returns (bytes4[] memory out) {
        string memory j = vm.readFile(
            string.concat(
                vm.projectRoot(), "/", vm.envOr("FOUNDRY_OUT", string("out")), "/", face, ".sol/", face, ".json"
            )
        );
        string[] memory sigs = vm.parseJsonKeys(j, ".methodIdentifiers");
        out = new bytes4[](names.length);
        for (uint256 i; i < names.length; ++i) {
            for (uint256 k; k < sigs.length; ++k) {
                if (keccak256(bytes(vm.split(sigs[k], "(")[0])) == keccak256(bytes(names[i]))) {
                    out[i] = bytes4(keccak256(bytes(sigs[k])));
                }
            }
        }
    }

    /// The revert selector of a signed UA meta-transaction of `sel` (one zero word) by a native key, or 0 when it ran.
    function _uaProbe(address t, bytes4 sel) internal returns (bytes4 e) {
        bytes32 from = MetaTxLib.pad(vm.addr(SA_PK));
        MetaTxLib.UAMetaTransaction memory m = MetaTxLib.UAMetaTransaction(
            from,
            bytes.concat(sel, bytes32(0)),
            9,
            UAMetaTxBase(t).mtxNonce(from, 9),
            block.timestamp + 300,
            0,
            address(0),
            0,
            address(0)
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SA_PK, UAMetaTxBase(t).mtxDigest(m));
        bytes memory cd = abi.encodeCall(UAMetaTxBase.mtxExecute, (m, UACall.auth(from, abi.encodePacked(r, s, v))));
        uint256 snap = vm.snapshotState();
        (bool ok, bytes memory ret) = t.call(cd);
        vm.revertToState(snap);
        if (!ok && ret.length >= 4) e = bytes4(ret);
    }

    // ------------------------------------------------------------------ the ordered pages (ZAP-0066, ZAP-0056)

    /// After a mixed history on X (three deposits, label 0 excluded, its ragequit, note 1's withdraw, a fourth deposit):
    /// `poolDeposits` lists every label in deposit order, the excluded one included with `excluded` set, each record its
    /// keyed one; `poolSpends` lists the ragequit then the withdraw, each `nf` with its record, and `spendCount`.
    function test_pagesInOrder() public {
        bytes32[32] memory sib;
        (sib,) = _tree(_leavesOf(xtok, 100), 0);
        bytes32 l0 = _labelOf(xtok, 0);
        vm.prank(issuer);
        IZetherPool(xtok).poolExclude(l0, REF, sib, EnvKit.codeUidOf(xtok));
        _ragequit();
        _withdraw(1, _w(1));
        _deposit(xtok, 0xC3);

        (bytes32[] memory labels, ZetherPoolTypes.ZetherPoolDepositRecord[] memory recs) =
            IZetherPool(xtok).poolDeposits(0, 100);
        assertEq(labels.length, 4, "every deposit");
        for (uint256 i; i < 4; ++i) {
            assertEq(labels[i], _labelOf(xtok, uint64(i)), "deposit order");
            assertEq(recs[i].depositIndex, i);
            assertEq(recs[i].excluded, i == 0, "excluded listed, flagged");
            assertEq(keccak256(abi.encode(recs[i])), keccak256(abi.encode(IZetherPool(xtok).poolDeposit(labels[i]))));
        }
        (ZetherPoolTypes.ZetherPoolSpendRecord[] memory sp, uint64 count) = IZetherPool(xtok).poolSpends(0, 100);
        assertEq(count, 2);
        assertEq(sp.length, 2);
        assertEq(sp[0].nullifier, vm.parseJsonBytes32(rqRows, ".rows[0].nullifier"), "the ragequit first");
        assertEq(sp[0].record.kind, ZetherPoolTypes.SPEND_RAGEQUIT);
        assertEq(sp[1].nullifier, _w(1).nullifier, "then the withdraw");
        assertEq(sp[1].record.kind, ZetherPoolTypes.SPEND_WITHDRAW);
        assertEq(sp[1].record.amount, _w(1).amount);
        assertEq(sp[1].record.fee, _w(1).fee);
        for (uint256 i; i < 2; ++i) {
            assertEq(
                keccak256(abi.encode(sp[i].record)),
                keccak256(abi.encode(IZetherPool(xtok).poolNullifier(sp[i].nullifier))),
                "the keyed record"
            );
        }
        (sp,) = IZetherPool(xtok).poolSpends(1, 5);
        assertEq(sp.length, 1, "a page from 1");
        assertEq(sp[0].nullifier, _w(1).nullifier);
    }

    /// Every paged view: `n = 100` served, `n = 101` `PageTooLarge(101)` (never clamped); a page past the end is empty.
    function test_pageBound() public {
        _ragequit();
        IZetherPool p = IZetherPool(xtok);
        (bytes32[] memory labels,) = p.poolDeposits(0, 100);
        assertEq(labels.length, 3);
        (ZetherPoolTypes.ZetherPoolSpendRecord[] memory sp,) = p.poolSpends(0, 100);
        assertEq(sp.length, 1);
        assertEq(p.poolLeaves(0, 100).length, p.poolNextIndex());
        assertEq(p.poolDeliveries(0, 100).length, p.poolDeliveryCount());
        (sp,) = p.poolSpends(1, 100);
        assertEq(sp.length, 0, "past the end");
        bytes memory err = abi.encodeWithSelector(IOpenFactory.PageTooLarge.selector, uint256(101));
        vm.expectRevert(err);
        p.poolSpends(0, 101);
        vm.expectRevert(err);
        p.poolDeposits(0, 101);
        vm.expectRevert(err);
        p.poolLeaves(0, 101);
        vm.expectRevert(err);
        p.poolDeliveries(0, 101);
    }
}

/// @notice zether-pool L2 Task 26 (ZAP-0056, ZAP-0066): a recovering reader rebuilds every spend, memo, credit and link
///         from the pages alone, on the hidden withdraw rows of `hidden-entries.json` (H0 `FULL` with the copy, H2
///         `OPTIONAL` both ways, H3 with the auditor link). UNAUDITED.
contract PoolViewsRecoveryTest is PoolHiddenBase {
    function setUp() public {
        _hiddenScenario();
        _hLoad();
    }

    function _same(IZetherToken.G1 memory a, IZetherToken.G1 memory b, string memory m) internal pure {
        assertEq(keccak256(abi.encode(a)), keccak256(abi.encode(b)), m);
    }

    /// Rows 0, 2, 3 and 4 land; on each token the reader takes the deposits, leaves and spends from the pages: each
    /// spend's `nf`, its kind (hidden), the memo, the credit (`cW`, `dW`, `cWa`, `dWa`, its key epoch) and, on H3, the
    /// link (`cA`, `dA`, `cCp`) equal what the row sent; the deposits page equals the deposits made.
    function test_recoveryNeedsNoKeyedRead() public {
        uint8[4] memory rows = [0, 2, 3, 4];
        HRow[4] memory sent;
        for (uint256 i; i < 4; ++i) {
            sent[i] = _hrow(rows[i]);
            _send(sent[i]);
        }
        for (uint256 i; i < 4; ++i) {
            HRow memory r = sent[i];
            uint256 pos = rows[i] == 3 ? 1 : 0; // rows 2 and 3 on H2, in order
            (ZetherPoolTypes.ZetherPoolSpendRecord[] memory sp, uint64 count) = IZetherPool(r.t).poolSpends(0, 100);
            assertEq(sp.length, count);
            ZetherPoolTypes.ZetherPoolSpendRecord memory s = sp[pos];
            assertEq(s.nullifier, r.w.nullifier, "nf");
            assertEq(s.record.kind, ZetherPoolTypes.SPEND_WITHDRAW_HIDDEN, "kind");
            assertEq(s.record.withdrawMemo, r.w.wMemo, "memo");
            _same(s.credit.cW, r.credit.cW, "cW");
            _same(s.credit.dW, r.credit.dW, "dW");
            _same(s.credit.cWa, r.credit.cWa, "cWa");
            _same(s.credit.dWa, r.credit.dWa, "dWa");
            if (rows[i] == 4) {
                _same(s.link.cA, r.link.cA, "cA");
                _same(s.link.dA, r.link.dA, "dA");
                _same(s.link.cCp, r.link.cCp, "cCp");
            } else {
                assertEq(s.link.keyEpoch, 0, "no link");
            }
            (bytes32[] memory labels, ZetherPoolTypes.ZetherPoolDepositRecord[] memory recs) =
                IZetherPool(r.t).poolDeposits(0, 100);
            assertEq(labels.length, IZetherPool(r.t).poolDepositCount(), "every deposit");
            for (uint256 k; k < labels.length; ++k) {
                assertEq(recs[k].depositIndex, k);
                assertEq(recs[k].depositor, dep);
            }
            assertEq(IZetherPool(r.t).poolLeaves(0, 100).length, IZetherPool(r.t).poolNextIndex(), "every leaf");
        }
    }
}

/// @notice ZPX-0012: the two pages side by side over spends of the four kinds. The withdraw and the ragequit land with the
///         pool set's `verify` answered by a mock (their proofs are other scenarios'), the hidden withdraw and the taxed
///         payments with their own proofs. UNAUDITED.
contract PoolTaxedPageTest is PoolTaxEntryBase {
    function setUp() public {
        _taxScenario();
        _kemRecords();
    }

    /// Kind 1: `V - 10` to a public account, fee 0.
    function _publicWithdraw(bytes32 nf) internal {
        ZetherPoolTypes.ZetherPoolWithdraw memory w;
        (, w.chainUid) = _separator(t10);
        (bytes32[30] memory roots, uint64 seq) = IZetherPool(t10).poolRoots();
        (w.root, w.nullifier, w.changeLeaf) = (roots[(seq - 1) % 30], nf, bytes32(uint256(0xC1)));
        (w.leg, w.recipient) = (ZetherPoolTypes.LEG_PUBLIC, MetaTxLib.pad(address(0xB0B0)));
        (w.amount, w.validUntilBlock) = (V - 10, VUB);
        ZetherPoolTypes.ZetherPoolDelivery memory none;
        ZetherPoolTypes.ZetherPoolAuditorLink memory nolink;
        IZetherPool(t10).mtxPoolWithdraw(w, none, nolink, hex"01");
    }

    /// Kind 2: the depositor's label 0.
    function _ragequit(bytes32 nf) internal {
        bytes32 label = _labelOf(t10, 0);
        (bytes32 sep, bytes32 uid) = _separator(t10);
        (bytes32 sh,) = th.ragequitStatement(ZetherPoolLib.Typed(sep, uid), label, 0, V, nf, VUB);
        (uint8 v, bytes32 r, bytes32 s) =
            vm.sign(DK, reg.uaAuthDigest(dep, ZetherPoolTypes.PURPOSE_ZETHER_POOL, th.ragequitSigned(sep, sh, hex"01")));
        IUARegistry.UASig memory auth;
        auth.signature = abi.encodePacked(r, s, v);
        IZetherPool(t10).mtxPoolRagequit(label, 0, V, nf, VUB, hex"01", auth);
    }

    /// `poolTaxedSpends` answers at `poolSpends`'s own positions, an element of a spend of another kind empty; `poolTaxed` is
    /// one element of it; `n = 101` is `PageTooLarge(101)`.
    function test_mixedPage_kinds1to4() public {
        TCall memory a = _ready("t1");
        _pay(a);
        bytes memory verify = abi.encodeWithSelector(IZetherPoolVerifier.verify.selector);
        vm.mockCall(_set(SET_OK), verify, "");
        _publicWithdraw(bytes32(uint256(0xF1)));
        _ragequit(bytes32(uint256(0xF2)));
        vm.clearMockedCalls();
        _kemRecords();
        _send(_plain());
        TCall memory b = _ready("t1_c_both");
        _pay(b);
        IZetherPoolTax p = IZetherPoolTax(t10);
        (ZetherPoolTypes.ZetherPoolSpendRecord[] memory s, uint64 n) = IZetherPool(t10).poolSpends(0, 100);
        (ZetherPoolTypes.ZetherPoolTaxedSpend[] memory x, uint64 m) = p.poolTaxedSpends(0, 100);
        assertEq(n, 5);
        assertEq(m, 5);
        assertEq(x.length, 5, "one position each");
        uint8[5] memory kinds = [4, 1, 2, 3, 4];
        ZetherPoolTypes.ZetherPoolTaxedSpend memory none;
        ZetherPoolTypes.ZetherPoolCreditRecord memory noCredit;
        for (uint256 i; i < 5; ++i) {
            bytes memory cr = abi.encode(s[i].credit);
            assertEq(keccak256(cr) == keccak256(abi.encode(noCredit)), kinds[i] != 3, "a credit of kind 3 alone");
            assertEq(cr, abi.encode(IZetherPool(t10).poolCredit(s[i].nullifier)), "the keyed credit");
            assertEq(s[i].record.kind, kinds[i], "the order of the landings");
            assertEq(abi.encode(x[i]), abi.encode(p.poolTaxed(s[i].nullifier)), "the keyed element");
            if (kinds[i] != 4) assertEq(abi.encode(x[i]), abi.encode(none), "empty where the spend is not taxed");
            else assertEq(x[i].tax.taxClass, 1);
        }
        assertEq(s[0].nullifier, a.p.nullifier);
        assertEq(s[4].nullifier, b.p.nullifier);
        assertEq(x[4].creditRecord.length, 3 * 640);
        (x,) = p.poolTaxedSpends(4, 100);
        assertEq(x.length, 1, "a page from 4");
        assertEq(abi.encode(x[0]), abi.encode(p.poolTaxed(b.p.nullifier)));
        (x,) = p.poolTaxedSpends(5, 100);
        assertEq(x.length, 0, "past the end");
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.PageTooLarge.selector, uint256(101)));
        p.poolTaxedSpends(0, 101);
    }
}
