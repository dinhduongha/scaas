// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {NormalZetherToken} from "../../../src/zether/NormalZetherToken.sol";
import {IZetherToken} from "../../../src/zether/IZetherToken.sol";
import {IZetherPool} from "../../../src/zether/pool/IZetherPool.sol";
import {ZetherPoolTypes} from "../../../src/zether/pool/ZetherPoolTypes.sol";
import {poolGasRow} from "../../gas/SdkGasConfZetherPool.sol";
import {PoolIntegratedBase} from "./harness/PoolIntegratedFixture.t.sol";

/// @notice zether-pool L2 Task 32 (ZAP-0048): the integrated maximum, the hidden-amount withdraw of `circuitId` 15
///         (`CREATOR`, association under `CHAIN_DERIVED`, the auditor link, a delivery record, `BUNDLE`, the auditor
///         copy, a first credit) on the rows of `integrated-entries.json`, and the worst-case root scan: `_inWindow` reads
///         the window in slot order, so the costliest known root is the one at slot 29 of a full window (row 0), against
///         slot 2 (row 1). UNAUDITED.
contract PoolWithdrawIntegratedTest is PoolIntegratedBase {
    function setUp() public {
        _integratedScenario();
        _iLoad();
    }

    /// Both trees' windows full, row `i`'s roots at slot `k` of each.
    function _atSlot(HRow memory r, uint256 k) internal view {
        (bytes32[30] memory roots, uint64 n) = IZetherPool(r.t).poolRoots();
        assertEq(n, 30, "the note window full");
        assertEq(roots[k], r.w.root, "the row's note root at the slot");
        (bytes32[30] memory a, uint32 w,) = IZetherPool(r.t).poolAssocRoots();
        assertEq(w, 30, "the association window full");
        assertEq(a[k], r.w.aspRoot, "the row's association root at the slot");
    }

    /// Row 0 accepted with every part: the spend, the credit with the auditor copy into alice's untouched pending, the
    /// link record, the delivery record.
    function test_integratedAccepted() public {
        HRow memory r = _irow(0);
        _atSlot(r, 29);
        IZetherToken.AccountState memory a0 = NormalZetherToken(r.t).accountState(alice.ua);
        assertEq(a0.pendingSeq, 0, "alice untouched on I: a first credit");
        uint64 d0 = IZetherPool(r.t).poolDeliveryCount();
        _send(r);
        assertEq(IZetherPool(r.t).poolNullifier(r.w.nullifier).kind, ZetherPoolTypes.SPEND_WITHDRAW_HIDDEN, "spent");
        ZetherPoolTypes.ZetherPoolCreditRecord memory c = IZetherPool(r.t).poolCredit(r.w.nullifier);
        assertEq(keccak256(abi.encode(c.cWa)), keccak256(abi.encode(r.credit.cWa)), "the auditor copy");
        ZetherPoolTypes.ZetherPoolAuditorLinkRecord memory l = IZetherPool(r.t).poolAuditorLink(r.w.nullifier);
        assertEq(keccak256(abi.encode(l.cCp)), keccak256(abi.encode(r.link.cCp)), "the link record");
        assertEq(IZetherPool(r.t).poolDeliveryCount(), d0 + 1, "the delivery record");
        assertEq(NormalZetherToken(r.t).accountState(alice.ua).pendingSeq, a0.pendingSeq + 1, "the credit");
    }

    /// Task 32 (ZAP-0048): row 0, the integrated maximum with the worst-case root scan (both roots at slot 29), and row 1,
    /// the same entry with both roots at slot 2; each from setUp's state, regular and state apart (`poolGasRow`).
    function test_sdkGas_integrated() public {
        uint256 s = vm.snapshotState();
        (uint256 last,) = _gasRow("zether_mtxPoolWithdrawHidden_fresh_integrated_last_slot", 0, 29);
        vm.revertToState(s);
        (uint256 early,) = _gasRow("zether_mtxPoolWithdrawHidden_fresh_integrated", 1, 2);
        assertGt(last, early, "the scan to slot 29 costs more than to slot 2");
    }

    function _gasRow(string memory key, uint256 i, uint256 slot) internal returns (uint256, uint256) {
        HRow memory r = _irow(i);
        _atSlot(r, slot);
        _send(r);
        return poolGasRow(
            key,
            abi.encodeCall(IZetherPool.mtxPoolWithdrawHidden, (r.w, r.credit, r.sigma, r.delivery, r.link, r.proof))
        );
    }
}
