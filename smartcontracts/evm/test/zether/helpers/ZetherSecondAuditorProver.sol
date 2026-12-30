// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {ZetherTaxProver} from "./ZetherTaxProver.sol";

/// @notice TEST ONLY: `Z_TX2` and `Z_TX_TAX2` (spec 2026-12-27-second-auditor SAU-0010 to SAU-0012) on the test provers' parts:
///         `proveTransferMulti` and `proveTax` over a statement with C, whose op tag says which form it is. It checks no
///         witness: a false one, or a wrong point in the statement, gives a proof of which only that point's line fails.
contract ZetherSecondAuditorProver is ZetherTaxProver {
    bytes32 private constant OP_TAX = keccak256("SCAAS-ZETHER-OP-TRANSFER-TAX-AUD2-V1/HASH");

    function _tax(bytes memory s) private pure returns (bool) {
        return bytes32(s) == OP_TAX;
    }

    /// `Y_f Y_a Y_c C_acc D_acc D_out C_deb`: the built indexes with `Y_c` left out; 2 is `Y_c` no more.
    function _sp(Env memory e, bytes memory s, uint256 i) internal pure override returns (bytes memory) {
        return _slice(s, (_tax(s) ? PTS_AT : HEADER + 32) + (i < 2 ? i : i + 1) * e.p, e.p);
    }

    /// `Y_c`.
    function _yc(Env memory e, bytes memory s) private pure returns (bytes memory) {
        return _slice(s, (_tax(s) ? PTS_AT : HEADER + 32) + 2 * e.p, e.p);
    }

    function _lp(Env memory e, bytes memory s, uint256 j) internal pure override returns (bytes memory) {
        if (_tax(s)) return _slice(s, PTS_AT + (j == 0 ? 7 : 8 + 4 * j) * e.p, e.p);
        return _slice(s, HEADER + 64 + (7 + 5 * j) * e.p, e.p);
    }

    /// C's copy is on every leg of a transfer and on the payee's of a taxed payment.
    function _hasCopy(Env memory e, bytes memory s, uint256 j) internal pure override returns (bool) {
        return !_tax(s) || j == 0 || !_isZero(_sp(e, s, 1));
    }

    /// `A_aud_j A_Daud_j [A_aud2_j]`.
    function _legAudCommits(Env memory e, bytes memory s, uint256 j, uint256 kv, uint256 kt)
        internal
        view
        override
        returns (bytes memory)
    {
        bytes memory a = _audCommits(e, _sp(e, s, 1), kv, kt);
        if (_tax(s) && j != 0) return a;
        bytes memory aud = _slice(a, 0, e.p);
        return bytes.concat(aud, e.v.g1MulBase(kt), _m2(e.v, e.g, kv, _yc(e, s), kt));
    }
}
