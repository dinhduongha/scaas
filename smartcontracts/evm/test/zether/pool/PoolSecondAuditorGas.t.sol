// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {NormalZetherToken} from "../../../src/zether/NormalZetherToken.sol";
import {IZetherSecondAuditor} from "../../../src/zether/IZetherSecondAuditor.sol";
import {IZetherToken} from "../../../src/zether/IZetherToken.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {
    poolAuditorReplaced,
    poolGasOf,
    poolGasRow,
    poolGasRowInUse,
    poolStandIns
} from "../../gas/SdkGasConfZetherPool.sol";
import {PoolSecondHiddenBase, PoolSecondTaxBase} from "./harness/PoolSecondAuditorFixture.t.sol";

/// The SDK's rows of the pool's hidden withdraw with a second auditor C (`mtxPoolWithdrawHiddenSecondAuditor`, SAU-0070), with the
/// token's auditor's copy and C's first entry: each record mode, without the auditor link and with it, to an account whose pending is
/// untouched (`first`), has its first point alone (`pendc`) or both (`full`), as the twin's (`PoolWithdrawHidden.t.sol`). UNAUDITED.
contract PoolSecondHiddenGasTest is PoolSecondHiddenBase {
    function setUp() public {
        _secondScenario();
        _gasTokens();
        hrows = vm.readFile(_path(SGASES));
    }

    function test_sdkGas_secondWithdrawHidden_bundle() public {
        _rows(0);
    }

    function test_sdkGas_secondWithdrawHidden_compact() public {
        _rows(1);
    }

    function test_sdkGas_secondWithdrawHidden_bundleLink() public {
        _rows(2);
    }

    function test_sdkGas_secondWithdrawHidden_compactLink() public {
        _rows(3);
    }

    function _rows(uint256 i) private {
        SRow memory s = _srow(i, _gcase(i));
        uint256 snap = vm.snapshotState();
        _pendingIs(s.r.t, false, false);
        _row(s, i, "first");
        vm.revertToState(snap);
        vm.prank(dAddr);
        NormalZetherToken(s.r.t).mtxShield(ZetherTypes.UA.unwrap(alice.ua), 1);
        _pendingIs(s.r.t, true, false);
        _row(s, i, "pendc");
        vm.revertToState(snap);
        _otherCredit(i);
        _pendingIs(s.r.t, true, true);
        _row(s, i, "full");
    }

    /// Another hidden credit to alice, its proof answered by a stand-in.
    function _otherCredit(uint256 i) private {
        SRow memory o = _srow(i, _gcase(i));
        o.r.w.nullifier = bytes32(uint256(o.r.w.nullifier) ^ 1);
        bytes memory code = sets[SET_OK].code;
        poolStandIns(sets[SET_OK]);
        _send(o);
        vm.clearMockedCalls();
        vm.etch(sets[SET_OK], code);
    }

    /// The row on a token whose auditor was replaced once, which gives a record's `keyEpoch` a slot of its own: what the word adds is the
    /// difference of the same call at epoch 1 and at 0 with the proof answered by a stand-in (the twin's `_gasRowEpoch`).
    function _row(SRow memory s, uint256 i, string memory pending) private {
        bytes memory cd = abi.encodeCall(
            IZetherSecondAuditor.mtxPoolWithdrawHiddenSecondAuditor,
            (s.r.w, s.r.credit, s.a, s.r.sigma, s.r.delivery, s.r.link, s.r.proof)
        );
        uint256 snap = vm.snapshotState();
        poolStandIns(sets[SET_OK]);
        _send(s);
        (uint256 regular, uint256 state) = poolGasOf(cd);
        vm.revertToState(snap);
        poolStandIns(sets[SET_OK]);
        poolAuditorReplaced(s.r.t);
        _send(s);
        (uint256 regular1, uint256 state1) = poolGasOf(cd);
        vm.clearMockedCalls();
        vm.revertToState(snap);
        assertTrue(state1 == state || state1 - state == 97_920, "at most one new slot (EIP-8037)");
        _send(s);
        uint256 more = regular1 > regular ? regular1 - regular : 0;
        poolGasRowInUse(
            string.concat("zether_mtxPoolWithdrawHiddenSecondAuditor_fresh_", _gcase(i).name, "_", pending),
            cd,
            [more, state1 - state]
        );
    }

    /// Alice's `pendC` and `pendD` on `t` populated as `c` and `d` say.
    function _pendingIs(address t, bool c, bool d) private view {
        IZetherToken.AccountState memory a = NormalZetherToken(t).accountState(alice.ua);
        IZetherToken.AccountState memory o = NormalZetherToken(t).accountState(ZetherTypes.UA.wrap(bytes32(uint256(1))));
        assertEq(keccak256(a.pendingC) != keccak256(o.pendingC), c, "pendC before the credit");
        assertEq(keccak256(a.pendingD) != keccak256(o.pendingD), d, "pendD before the credit");
    }
}

/// The SDK's rows of the taxed payment from the pool with C (`mtxPoolPayWithTaxSecondAuditor`), the 78 forms of the twin's
/// (`PoolWithdrawTaxGas.t.sol`): every pair of legs and bounds with a reference and 0, 1 or 2 envelopes, on the cheapest and the dearest
/// circuit. UNAUDITED.
contract PoolSecondTaxGasTest is PoolSecondTaxBase {
    function setUp() public {
        _secondGasScenario();
        _kemRecords();
    }

    function _rows(uint256 group, string memory first) private {
        assertEq(trows.length, 78, "the scenario's rows");
        assertEq(trows[group * 13].name, first, "the group's rows");
        for (uint256 i = group * 13; i < group * 13 + 13; ++i) {
            uint256 snap = vm.snapshotState();
            STCall memory s = _readySecond(trows[i].name);
            _paySecond(s);
            poolGasRow(string.concat("zether_mtxPoolPayWithTaxSecondAuditor_fresh_", trows[i].name), _sdata(s));
            vm.revertToState(snap);
        }
    }

    function test_sdkGas_secondPayWithTax_c8_env0() public {
        _rows(0, "c8_t3_ref0");
    }

    function test_sdkGas_secondPayWithTax_c8_env1() public {
        _rows(1, "c8_t3_ref1");
    }

    function test_sdkGas_secondPayWithTax_c8_env2() public {
        _rows(2, "c8_t3_ref2");
    }

    function test_sdkGas_secondPayWithTax_c15_env0() public {
        _rows(3, "c15_t3_ref0");
    }

    function test_sdkGas_secondPayWithTax_c15_env1() public {
        _rows(4, "c15_t3_ref1");
    }

    function test_sdkGas_secondPayWithTax_c15_env2() public {
        _rows(5, "c15_t3_ref2");
    }
}
