// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {ZetherTaxFixture} from "./helpers/ZetherTaxFixture.sol";
import {ZetherTypes} from "../../src/zether/ZetherTypes.sol";
import {IZetherToken} from "../../src/zether/IZetherToken.sol";

/// ZTX-0023: after any sequence of taxed payments, plain transfers, shields, unshields and rollovers every account holds what
/// the sequence says, `balanceOf(SHIELD_POOL) == totalShielded · shieldScale` and the balances sum to `totalShielded`.
abstract contract ZetherTaxInvariantsBase is ZetherTaxFixture {
    User[5] internal us; // the sender first, then the three receivers and `carol`
    uint256[5] internal acc;
    uint256[5] internal pend;

    function setUp() public override {
        super.setUp();
        (us[0], us[1], us[2], us[3], us[4]) = (alice, bob, taxU, dave, carol);
        acc[0] = BAL;
        _floors(0, 5);
    }

    /// forge-config: default.fuzz.runs = 4
    function testFuzz_anySequence(uint256 seed) public {
        _check();
        for (uint256 i; i < 6; ++i) {
            uint256 x = uint256(keccak256(abi.encode(seed, i)));
            _op(x % 5, x >> 8);
            _check();
        }
        _op(0, 1); // a taxed payment in every sequence
        _check();
    }

    function _op(uint256 k, uint256 x) internal {
        if (k == 0) _taxed(x);
        else if (k == 1) _plain(1 + x % 50);
        else if (k == 2) _shield(x % 5, 1 + (x >> 8) % 50);
        else if (k == 3) _unshield(1 + x % 50);
        else _roll(x % 5);
    }

    function _taxed(uint256 x) internal {
        Pay memory p = _pay(10 * (1 + x % 20), 1 + x % 20);
        if (x >> 8 & 1 == 1) (p.feeLeg, p.fee) = (true, 5 + (x >> 16) % 5);
        if (x >> 9 & 1 == 1) p.ben = cId;
        _land(p, acc[0]);
        acc[0] -= p.n + p.tax + p.fee + (p.ben == 0 ? 0 : FEE);
        pend[1] += p.n;
        pend[2] += p.tax;
        pend[3] += p.fee;
    }

    function _plain(uint256 v) internal {
        Tx memory t = _proveTransfer(tok, alice, bob, v, acc[0], _none(), 0);
        tok.mtxConfidentialTransferSingle(
            _zSingle(t.payload, _none()), _namedAud(_zSingle(t.payload, _none())), 0, t.proof
        );
        acc[0] -= v;
        pend[1] += v;
    }

    function _shield(uint256 i, uint256 v) internal {
        _fund(tok, us[i], v);
        pend[i] += v;
    }

    function _unshield(uint256 v) internal {
        (bytes memory payload, bytes memory proof) = _proveUnshield(tok, alice, v, acc[0], address(0xB0C), _none(), 0);
        tok.mtxUnshield(_zBurn(payload, _none()), v, nidOf(address(0xB0C)), proof);
        acc[0] -= v;
    }

    function nidOf(address a) internal pure returns (bytes32) {
        return bytes32(uint256(uint160(a)));
    }

    function _roll(uint256 i) internal {
        IZetherToken.AccountState memory s = tok.accountState(us[i].ua);
        if (pend[i] == 0) return;
        tok.mtxRollOver(ZetherTypes.UA.unwrap(us[i].ua), s.pendingSeq);
        acc[i] += pend[i];
        pend[i] = 0;
    }

    function _check() internal view {
        uint256 sum;
        for (uint256 i; i < 5; ++i) {
            assertTrue(_holds(tok, us[i], acc[i], true), "acc");
            assertTrue(_holds(tok, us[i], pend[i], false), "pending");
            sum += acc[i] + pend[i];
        }
        assertEq(sum, tok.totalShielded(), "the balances sum to totalShielded");
        assertEq(tok.balanceOf(SHIELD_POOL_), sum * SCALE, "SHIELD_POOL");
    }
}

contract ZetherTaxInvariantsKind10Test is ZetherTaxInvariantsBase {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }
}

contract ZetherTaxInvariantsKind11Test is ZetherTaxInvariantsBase {
    function _isWrapped() internal pure override returns (bool) {
        return true;
    }
}
