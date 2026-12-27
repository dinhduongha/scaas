// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {PqzTaxFixture} from "./PqzTaxFixture.sol";
import {IPqzTaxedPayment} from "../../../src/pqz/IPqzTaxedPayment.sol";
import {ZetherTaxFixture} from "../../zether/helpers/ZetherTaxFixture.sol";
import {PoolTaxEntryBase} from "../../zether/pool/harness/PoolTaxEntryFixture.t.sol";

/// PFS-0011, PFS-0017 (spec 2026-12-27-payment-from-state.md): a taxed payment records its versions and its fee in words it wrote
/// before. The number of slots each form writes is the one counted on the commit before that change. UNAUDITED.
abstract contract SlotsWritten is Test {
    /// The slots of `t` written since `vm.record()`.
    function _written(address t) internal view returns (uint256 n) {
        (, bytes32[] memory w) = vm.accesses(t);
        for (uint256 i; i < w.length; ++i) {
            uint256 j;
            while (w[j] != w[i]) ++j;
            if (j == i) ++n;
        }
    }
}

contract ZetherTaxSlotsTest is ZetherTaxFixture, SlotsWritten {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    function test_slotsWritten() public {
        _floors(0, 5);
        Pay memory p = _payFee(100, 10, 5);
        p.ben = cId;
        vm.record();
        _land(p, BAL);
        assertEq(_written(address(tok)), 61, "no new slot");
    }
}

contract PqzTaxSlotsTest is PqzTaxFixture, SlotsWritten {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    function test_slotsWritten() public {
        _one(18);
    }

    /// With a verifier fee (PFS-0015), `proofStore` 0.
    function test_slotsWritten_verifierFee() public {
        (vFee, vFeeMax) = (2, 10);
        _useOffchain(false, "slots");
        _one(19);
    }

    function _one(uint256 slots) private {
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, true, true, 1);
        t.beneficiaryUA = more[6];
        vm.record();
        _land(t);
        assertEq(_written(address(tok)), slots, "no new slot");
    }
}

contract ZetherPoolTaxSlotsTest is PoolTaxEntryBase, SlotsWritten {
    function test_slotsWritten() public {
        _taxScenario();
        _kemRecords();
        TCall memory c = _ready("t1_c_both");
        vm.record();
        _pay(c);
        assertEq(_written(c.t), 80, "no new slot");
    }
}
