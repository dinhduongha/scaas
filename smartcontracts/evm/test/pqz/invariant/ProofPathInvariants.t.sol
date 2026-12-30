// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";

import {console2} from "forge-std/Test.sol";
import {PqzFixture} from "../helpers/PqzFixture.sol";
import {ProofPathHandler} from "./ProofPathHandler.t.sol";
import {PqzLayer} from "../../../src/pqz/PqzLayer.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {PqzCt} from "../../../src/pqz/PqzCt.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {nid} from "../../helpers/Ids.sol";

/// Group 3h, T64 (spec 2026-11-06-pqz-proof-path §11.2): invariants P1-P7 and P1′ over `ProofPathHandler`'s actions (credits,
/// same-block shields, rollovers, un-rolls, every `NORMAL_PQZ` debit form, 3g rotations and migrations across versions,
/// `setProofStore`, `disableFeature(24)`). P2 rebuilds each debit's `T` from that one record and state by §2.3 (`prevBlob`'s `(u,
/// v_f)` + `Σ pending[p − Δp, p)` + `Trivial(shieldIn)`). P7 (Zether byte-equal) is the Zether suite's unchanged pins, held here
/// by the plus-zero gas rows of 7558a364. Mocked proofs (the handler's note). UNAUDITED.
contract ProofPathInvariantsTest is PqzFixture {
    ProofPathHandler internal h;

    function setUp() public {
        _stack();
        _mockOp(7, 1);
        bytes32[] memory u = new bytes32[](4);
        (u[0], u[1], u[2], u[3]) = (alice, bob, carol, _pqzUA(_pk(44), 44));
        h = new ProofPathHandler(reg, u);
        IFactoryToken.TokenConfig memory c = _cfg(uint256(1) << 40);
        c.features |= uint256(1) << GovernanceBits.PQZ_PROOF;
        (c.admin, c.roles.issuer, c.lockedFeatures) = (nid(address(h)), nid(address(h)), 0);
        tok = NormalPqzToken(factory.createToken(IOpenFactory.TokenKind.NORMAL_PQZ, 1, abi.encode(c), "proof-path-inv"));
        h.setToken(tok);
        _public(tok, address(h), 1_000_000 * SCALE);
        targetContract(address(h));
        bytes4[] memory sel = new bytes4[](9); // the actions; debit three times (the forms are what P2-P5 read)
        (sel[0], sel[1], sel[2], sel[3]) =
        (h.shield.selector, h.rollOver.selector, h.rotate.selector, h.setMode.selector);
        (sel[4], sel[5], sel[6], sel[7], sel[8]) =
        (h.disable24.selector, h.debit.selector, h.debit.selector, h.debit.selector, h.bulk.selector);
        targetSelector(FuzzSelector({addr: address(h), selectors: sel}));
    }

    function _uas(uint256 i) internal view returns (bytes32) {
        return h.uas(i);
    }

    /// P1: every `i < pendingCount` of every version holds a non-zero slot; `cleared ≤ floor ≤ rolled ≤ pendingCount` (the
    /// reason M16, `_trivial`'s bound `lo = rolled`, is equivalent on the built code: `max(floor, rolled) = rolled`).
    function _p1(bytes32 u) internal view {
        for (uint64 v; v <= reg.pqzKeyLatest(u); ++v) {
            IPqzToken.AccountState memory a = tok.pqzAccount(u, v);
            assertTrue(a.floor <= a.rolled && a.rolled <= a.pendingCount, "P1: floor <= rolled <= pendingCount");
            for (uint64 i; i < a.pendingCount; ++i) {
                assertTrue(tok.pqzPending(u, v, i) != 0, "P1: no pending slot deleted");
            }
        }
    }

    /// `(uOff, vOff)` of an op blob from `R` (`rOf`): a burn's `R` is `P(u')`, a transfer's `salt ‖ u ‖ …`; `v_f` follows `R`.
    function _uv(address blob) internal view returns (uint256, uint256) {
        uint256 r = PqzCore.rOf(blob).length;
        return r == PqzCt.PKP ? (0, PqzCt.PKP) : (16, r);
    }

    /// P2: `T_k` of `(u, k)` from its record alone (spec §2.3).
    function _t(bytes32 u, uint64 k) internal view returns (bytes memory) {
        IPqzToken.DebitRecordView memory r = tok.pqzDebitRecord(u, k);
        bytes memory c = new bytes(PqzCt.CT);
        if (r.prevBlob != address(0)) {
            (uint256 uo, uint256 vo) = _uv(r.prevBlob);
            PqzCt.loadBlob(r.prevBlob, uo, vo, c);
        }
        bytes[] memory plus = new bytes[](r.deltaP);
        for (uint256 i; i < r.deltaP; ++i) {
            plus[i] = tok.pqzPendingCt(u, r.keyVersion, r.p - r.deltaP + uint64(i));
        }
        return ct.sum(c, plus, new bytes[](0), r.shieldIn);
    }

    function _recWords(bytes32 u, uint64 k) internal view returns (uint256 w0, uint256 w1) {
        uint256 s0 =
            uint256(keccak256(abi.encode(uint256(k), keccak256(abi.encode(u, uint256(PqzCore._STORAGE) + 19)))));
        (w0, w1) = (uint256(vm.load(address(tok), bytes32(s0))), uint256(vm.load(address(tok), bytes32(s0 + 1))));
    }

    /// P2, P3, P5 for every debit of `u`.
    function _records(bytes32 u) internal view {
        uint64 n = tok.pqzAccount(u, 0).sendCounter;
        assertEq(n, h.debits(u), "P3: sendCounter = the debits that landed");
        (uint256 end,) = _recWords(u, n);
        assertEq(end, 0, "P3: no record at sendCounter");
        for (uint64 k; k < n; ++k) {
            (uint256 w0, uint256 w1) = _recWords(u, k);
            assertTrue(w0 != 0 && w0 & PqzCore.RECORD != 0, "P3: a record for every k < sendCounter");
            assertEq(keccak256(abi.encode(w0, w1)), h.recHash(u, k), "P3: a record never changes after it is written");
            uint64 last = h.lastBefore(u, k);
            if (w0 & PqzCore.WIDE != 0) {
                assertEq(uint64(w1 >> 64), last == 0 ? 0 : last - 1, "P3: prevCounter, the version's previous debit");
                assertEq(uint64(w1 >> 128), h.verOf(u, k), "P3: the record's key version");
            } else {
                assertEq(w1, 0, "P3: no w1 when narrow");
                assertTrue(last == 0 || last == k, "P3: a narrow record follows k - 1 of its version");
                assertEq(h.verOf(u, k), 0, "P3: a narrow record is of version 0");
            }
            assertEq(
                keccak256(_t(u, k)),
                h.tHash(u, k),
                string.concat(
                    "P2: T from the one record = the statement's T, ", vm.toString(u), " ", vm.toString(uint256(k))
                )
            );
            assertEq(uint8(w0 >> 8), h.modeAt(u, k), "P5: the record's proofStore = the setting at its debit");
        }
        for (uint64 v; v <= reg.pqzKeyLatest(u); ++v) {
            uint64 ld = tok.pqzAccount(u, v).lastDebit;
            if (ld != 0) assertEq(h.verOf(u, ld - 1), v, "P3: lastDebit names a debit of its version");
        }
    }

    /// forge-config: default.invariant.runs = 24
    /// forge-config: default.invariant.depth = 32
    function invariant_proofPath() public view {
        for (uint256 i; i < h.uaCount(); ++i) {
            _p1(_uas(i));
            _records(_uas(i));
        }
        assertEq(h.changedBelow(), 0, "P1': a pending entry below a past max(floor, rolled) never changes");
        assertEq(
            h.badTail(), 0, "P4: every own blob ends with its ownTag, kv and n; memoHash = keccak256(memo || ownTag)"
        );
        assertEq(h.badLog(), 0, "P5: LOG <=> exactly one PqzDebitProof with the verified header and the calldata proof");
        assertEq(h.badMode(), 0, "bit 24: setProofStore lands while the bit is set, never after disableFeature(24)");
        assertEq(tok.totalShielded(), h.shielded(), "P6: the pool");
        _assertConservation(tok);
        for (uint256 i; i < h.uaCount(); ++i) {
            bytes32 u = _uas(i);
            (uint64 cur,,,) = reg.pqzKeyOf(u);
            for (uint64 v = cur + 1; v <= reg.pqzKeyLatest(u); ++v) {
                assertEq(tok.pqzAccount(u, v).pendingCount, 0, "P6: 3g J1");
            }
        }
    }

    /// What each run reached (the log of `-vv`): debits that landed, those under `LOG`, rotations' effect on versions.
    function afterInvariant() public view {
        console2.log("proof-path run: debits landed / under LOG / rollovers", h.landed(), h.logged(), h.rolls());
    }

    /// The positive control: each action's path is reached and lands (the handler is not vacuous), under both modes, across a
    /// rotation, a migration, an un-roll and `disableFeature(24)`.
    function test_handler_reachesEveryPath() public {
        h.shield(0, 50, false);
        h.shield(0, 5, true); // merged into alice's tail entry
        h.shield(1, 50, false);
        h.shield(2, 50, false);
        assertEq(tok.pqzAccount(alice, 0).pendingCount, 1, "same block: one entry");
        h.debit(1, 1, 0, 1 << 4, false); // bob -> carol, op 1, shieldIn 1 (a wide record)
        assertEq(tok.pqzDebitRecord(bob, 0).shieldIn, 1, "wide by shieldIn");
        h.debit(2, 0, 1, 0, false); // carol -> alice, op 1 with the auditor
        h.setMode(1); // LOG
        h.debit(0, 0, 2, 3 << 8, false); // alice op 7 with the auditor
        h.debit(1, 0, 3, 1 << 8, false); // bob burns 1
        h.setMode(0); // NONE
        h.shield(0, 5, false);
        h.shield(0, 5, false);
        h.rollOver(0, 1); // alice: one of her two new entries rolled, so the refresh below at floor un-rolls it
        h.debit(0, 0, 4, 0, false); // alice refreshes at p = floor (an un-roll when below rolled)
        h.rotate(1); // bob: version 1 current
        h.debit(1, 0, 5, 0, true); // bob migrates from version 0
        h.disable24(0);
        h.setMode(1); // refused: frozen at NONE
        assertEq(h.landed(), 6, "every debit landed");
        assertEq(h.rolls(), 1, "the rollover landed");
        h.bulk(3, 17); // dave: 17 entries rolled, cleared moved to rolled - INLINE_MAX
        assertTrue(h.rolls() >= 2 && tok.pqzAccount(h.uas(3), 0).cleared > 0, "cleared moved");
        assertEq(h.logged(), 2, "two under LOG");
        assertEq(tok.proofStore(), PqzCore.NONE, "frozen");
        assertEq(abi.encode(h.badTail(), h.badLog(), h.badMode(), h.changedBelow()), abi.encode(0, 0, 0, 0));
        invariant_proofPath();
    }

    /// P7: no Zether gas pin moved in 3h (the plus-zero rows as at 7558a364; layout and selectors are the Zether suite's).
    /// The rows moved since, each with its task's old -> new (plus_zero_gas.json): T83 (ba280ade, the pay records) 86,106 /
    /// 86,084 / 69,133 / 69,133 / 46,434 / 46,456 / 142,438 / 142,450 -> 86,128 / 86,106 / 69,133 / 69,155 / 46,434 / 46,478 /
    /// 142,389 / 142,468; T66b (the body modules) -> 83,689 / 83,667 / 69,104 / 69,104 / 46,440 / 46,462 / 139,389 / 139,446;
    /// group 3l (7ba002dc, the faces' selector dispatch) mtxTransfer_wrappedZether 83,667 -> 83,645; merge3k (the merged faces'
    /// dispatch, 1bb15eac) uaExecuteTransfer_normalZether 139,389 -> 139,434, uaExecuteTransfer_wrappedZether 139,446 ->
    /// 139,424; round 3r T2 (the admin names in each face's dispatch) mtxTransfer_normalZether 83,689 -> 83,711,
    /// mtxTransfer_wrappedZether 83,645 -> 83,667. Fable review fixes 2026-11-11 (B P3-1: `_poolMove`'s native `UA_POOL`
    /// refusal, `transferToUA`'s `_subject()`): mtxTransfer 83,711 / 83,667 -> 83,825 / 83,781, transferToUA 69,104 / 69,104
    /// -> 69,307 / 69,307, uaExecuteTransfer 139,434 / 139,424 -> 139,496 / 139,486; fix2 CTR-GOV-0026 (the registry's dispatch: `rescue`)
    /// uaExecuteTransfer -> 139,518 / 139,508; fix2 recheck-2 P3-1 (CTR-GOV-0027, the faces' `renounceAdmin(bytes32)` in the
    /// dispatch) uaExecuteTransfer 139,518 / 139,508 -> 139,473 / 139,530; fix2 CTR-MTX-0086 (the payee-fee names: the
    /// faces' and P modules' dispatch order) mtxTransfer 83,825 / 83,781 -> 83,781 / 83,737; fix3 CTR-GOV-0028 (the faces' admin
    /// entries take `chainUid_`: the dispatch order) mtxTransfer 83,781 / 83,737 -> 83,803 / 83,759, transferToUA 69,307 /
    /// 69,307 -> 69,262 / 69,240, transfer 46,440 / 46,462 -> 46,417 / 46,418, uaExecuteTransfer 139,473 / 139,530 -> 139,517 /
    /// 139,574; fix3 owner 2026-11-13 (`renounceRole(uint8,bytes32)`: the dispatch order) mtxTransfer 83,803 / 83,759 ->
    /// 83,781 / 83,737, transferToUA 69,262 / 69,240 -> 69,240 / 69,329, transfer 46,417 / 46,418 -> 46,484 / 46,506,
    /// uaExecuteTransfer 139,517 / 139,574 -> 139,495 / 139,552; pqz-three-keys step 3 (K3-0003: the registry face dispatches
    /// eleven more selectors, `requireAuthorized` among them) uaExecuteTransfer 139,495 / 139,552 -> 139,537 / 139,594; round
    /// 3zb + 3zc (the wrapped Zether face's dispatch order: six supply-cap entries, the holder entries' chain word; no slot,
    /// no call moved, measured against 3fa153e4) mtxTransfer wrapped 83,737 -> 83,846, transferToUA wrapped 69,329 -> 69,239,
    /// transfer wrapped 46,506 -> 46,484, uaExecuteTransfer wrapped 139,594 -> 139,550; 3zh (owner 2026-11-15; the registry's
    /// `UAStore.expanded` part count, `requireAuthorized`'s refused-check branch) uaExecuteTransfer 139,537 / 139,550 -> 139,522 /
    /// 139,535; pqvault R1 (CTR-UA-0046: `requirePortableApp`, a selector more in the registry's dispatch, `requireAuthorized`
    /// reached sooner) 139,522 / 139,535 -> 139,436 / 139,449; set-auditor A2 (CTR-ZTH-0095: three entries more in each Zether
    /// face's dispatch) mtxTransfer normal 83,781 -> 83,759, transferToUA normal 69,240 -> 69,239, transfer wrapped 46,484 ->
    /// 46,506, uaExecuteTransfer wrapped 139,449 -> 139,471; multi-gen-verify (the registry's kind word flags, the holderOf walk on
    /// the signer path) transferToUA 69,273 / 69,273 -> 69,321 / 69,321, uaExecuteTransfer 139,486 / 139,521 -> 139,838 / 139,873; icp T1 (one more comparison,
    /// 0x0019, in `UAKinds.name()`'s if chain before the derived kinds, run by every derived `tag()`: +29 a registry call;
    /// each later native kind adds 29 again) uaExecuteTransfer 139,838 / 139,873 -> 139,867 / 139,902; ZAP-0054 Task 25b (the
    /// registry face's four payment-request selectors, -22 a registry call; CI run 47633975563) 139,867 / 139,902 -> 139,845 /
    /// 139,880; ZAP-0054 Task 25c (the six registration selectors, +22 a registry call) 139,845 / 139,880 -> 139,867 / 139,902;
    /// zether-pool L2 Task 17 (the public deposit and its six views in each Zether face's dispatch) mtxTransfer 83,759 /
    /// 83,824 -> 83,737 / 83,802, transfer 46,417 / 46,528 -> 46,484 / 46,506; Task 18 (`mtxPoolDepositHidden` in each
    /// Zether face's dispatch) mtxTransfer 83,737 / 83,802 -> 83,759 / 83,824, uaExecuteTransfer 139,867 / 139,902 -> 139,889 /
    /// 139,924; PQZ L2 Task 25d (`setPaymentRequest`'s new selector in the registry face's dispatch, -22 a registry call)
    /// uaExecuteTransfer 139,889 / 139,924 -> 139,867 / 139,902.
    /// ABS-0003 (`ERC20MetaTx`'s ledger bodies in `FaceLedgerLib` for the Zether faces' size rows: a direct `transfer` and
    /// `transferToUA` make one DELEGATECALL more; the faces' dispatch with the list's entries) mtxTransfer 83,759 / 83,846 ->
    /// 83,759 / 83,802, transferToUA 69,410 / 69,410 -> 73,239 / 73,262, transfer 46,462 / 46,462 -> 50,570 / 50,615,
    /// uaExecuteTransfer 139,845 / 139,880 -> 139,890 / 139,836; CTR-GOV-0038 (the level's two entries in the normal face's
    /// dispatch) normal only: mtxTransfer 83,759 -> 83,737, transferToUA 73,239 -> 73,217, transfer 50,570 -> 50,548.
    /// CTR-UA-0079's round (`UAKinds.name()` compares the derived kinds first): uaExecuteTransfer 139,890 / 139,836 -> 139,513 /
    /// 139,459.
    /// CTR-MTX-0023 (the token refused as the outer fee's recipient in every fee mode, on the typed path): mtxTransfer 83,737 /
    /// 83,802 -> 83,811 / 83,876, uaExecuteTransfer 139,513 / 139,459 -> 139,587 / 139,533.
    /// The payment-from-state round (its new entries in the faces' and the registry's dispatch, as c45adcec5 moved
    /// plus_zero_gas.json), normal / wrapped: mtxTransfer 83,811 / 83,876 -> 83,811 / 83,854, transferToUA 73,217 / 73,262 ->
    /// 73,305 / 73,218, transfer 50,548 / 50,615 -> 50,526 / 50,571, uaExecuteTransfer 139,587 / 139,533 -> 139,565 / 139,511.
    /// The second auditor's round (its entries in the Zether faces' dispatch, as e3ed60102 moved plus_zero_gas.json), normal
    /// / wrapped: mtxTransfer 83,811 / 83,854 -> 83,833 / 83,898, transferToUA 73,305 / 73,218 -> 73,195 / 73,240, transfer
    /// 50,526 / 50,571 -> 50,548 / 50,571, uaExecuteTransfer 139,565 / 139,511 -> 139,498 / 139,578.
    /// The test keeps P7's claim as: these rows are the pins.
    function test_P7_zetherPinsUnchanged() public view {
        string memory j = vm.readFile(string.concat(vm.projectRoot(), "/test/vectors/plus_zero_gas.json"));
        string[8] memory k = [
            "mtxTransfer_normalZether",
            "mtxTransfer_wrappedZether",
            "transferToUA_normalZether",
            "transferToUA_wrappedZether",
            "transfer_normalZether",
            "transfer_wrappedZether",
            "uaExecuteTransfer_normalZether",
            "uaExecuteTransfer_wrappedZether"
        ];
        uint256[8] memory at7558 = [uint256(83833), 83898, 73195, 73240, 50548, 50571, 139498, 139578]; // + B P3-1, CTR-GOV-0026, -0027, -0028, CTR-MTX-0086, K3-0003, 3zb + 3zc, 3zh, pqvault R1, set-auditor A2, bls-multi (the fourth library word), multi-gen-verify, icp T1, ZAP-0054 25b, 25c, zether-pool L2 T14 + T15 (module O), T17, T18, T19-T26 + the split (7755e65ba, as plus_zero_gas.json: mtxTransfer_wrapped 83,824 -> 83,846, transferToUA_normal 69,343 -> 69,410, transferToUA_wrapped 69,321 -> 69,432, transfer_normal 46,484 -> 46,462, transfer_wrapped 46,506 -> 46,484), PQZ L2 Task 25d, public wraps B3 (2454ee7fb, the kind 3 hook's two face rows: transferToUA_wrapped 69,432 -> 69,410, transfer_wrapped 46,484 -> 46,462), key-refresh Task 1 (990f8f1b9, the registry's dispatch: 139,867 -> 139,845, 139,902 -> 139,880)
        for (uint256 i; i < 8; ++i) {
            assertEq(vm.parseJsonUint(j, string.concat(".", k[i])), at7558[i], k[i]);
        }
    }
}
