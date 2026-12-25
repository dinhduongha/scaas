// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzTaxFixture} from "./PqzTaxFixture.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {IPqzTaxedPayment} from "../../../src/pqz/IPqzTaxedPayment.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {PqzNamed} from "../../pqz/helpers/PqzNamed.sol";

using PqzNamed for NormalPqzToken;
using PqzNamed for IPqzTaxedPayment;

/// PTX-0034's three invariants after any sequence of taxed payments (every form of a registry-key token), shields and rollovers on kind
/// 12: the pool holds the shielded supply, no pending slot is deleted or changed, no party passes `K_MAX`. UNAUDITED.
contract PqzTaxInvariantsTest is PqzTaxFixture {
    mapping(bytes32 => mapping(uint256 => uint256)) internal slot;
    mapping(bytes32 => uint256) internal seen;
    uint256 internal landed;

    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    /// forge-config: default.fuzz.runs = 24
    function testFuzz_anySequence(uint256 seed) public {
        _sequence(seed);
        assertGt(landed, 0, "not vacuous");
    }

    function _sequence(uint256 seed) internal {
        bytes32[4] memory u = [alice, bob, carol, feeUA];
        for (uint256 i; i < 24; ++i) {
            uint256 r = uint256(keccak256(abi.encode(seed, i)));
            vm.roll(block.number + 1 + r % 200); // a trivial tail merges in its own block only
            if (i == 0 || r % 4 < 2) {
                IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, r & 16 != 0, r & 32 != 0, i + 1);
                if (r & 64 != 0) _envelopes(t, true, r & 128 != 0);
                bytes32 a = PqzNamed.aud(address(tok), t);
                try _tax().mtxConfidentialPayWithTax(t, a, 0, 0, PROOF, _pqAuth(), "", _verdictOf(t, 0)) {
                    ++landed;
                } catch {}
            } else if (r % 4 == 2) {
                uint256 v = 1 + (r >> 16) % 50;
                _pub(address(this), v * SCALE);
                tok.mtxShield(u[(r >> 8) % 4], v);
            } else {
                try tok.mtxRollOver(u[(r >> 8) % 4], 0, 1 + (r >> 16) % 3) {} catch {}
            }
            _check(u);
        }
    }

    function _check(bytes32[4] memory u) internal {
        assertEq(tok.balanceOf(MetaTxLib.SHIELD_POOL), tok.totalShielded() * SCALE, "conservation");
        for (uint256 j; j < 4; ++j) {
            uint64 n = tok.pqzAccount(u[j], 0).pendingCount;
            assertGe(n, seen[u[j]], "pendingCount never falls");
            for (uint64 k; k < n; ++k) {
                uint256 x = tok.pqzPending(u[j], 0, k);
                assertTrue(x != 0, "no slot empty");
                if (k < seen[u[j]]) assertEq(x, slot[u[j]][k], "no slot changed");
                slot[u[j]][k] = x;
            }
            seen[u[j]] = n;
            assertLe(tok.pqzAccount(u[j], 0).accUnits, PqzCore.K_MAX, "K_MAX");
        }
    }
}
