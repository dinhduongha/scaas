// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {PqzCt} from "../../../src/pqz/PqzCt.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {PoolNotCanonical} from "../../../src/pqz/pool/PqzPoolTypes.sol";

/// @notice pqz-pool L2 Task 14 (PQP-0027, "The output ciphertext's wire form"): the shared case table of the packed fields.
///         Each present field (`u`, `vRecipient`, `vAuditor`; the link's `u` and `v` from Task 16) gets, one change at a time
///         against the positive control: one byte short and one byte long (`BadPayload(length)`), a coefficient equal to `q`
///         and one above it at the first and at the last coefficient (`PoolNotCanonical()`). No unused-bit row: no field has a
///         bit that belongs to no coefficient (PQP-0027). Every entry and statement view that takes a packed field runs the
///         whole table: Task 14's `mtxPoolWithdrawHidden` and `poolWithdrawHiddenStatement`; Tasks 15, 16 and 17 add theirs.
///         UNAUDITED.
library PqzPoolPackedCases {
    struct Case {
        string name;
        int256 lenDelta; // -1, +1: the field one byte short or long; 0: a coefficient changed
        bool last; // the last coefficient, else the first
        uint256 value; // the coefficient's new value (q or q + 1)
    }

    /// The six rows of one field, in order: short, long, `q` first, `q + 1` first, `q` last, `q + 1` last.
    function cases() internal pure returns (Case[6] memory c) {
        uint256 q = PqzSet.Q;
        c[0] = Case("one byte short", -1, false, 0);
        c[1] = Case("one byte long", 1, false, 0);
        c[2] = Case("q at the first coefficient", 0, false, q);
        c[3] = Case("q + 1 at the first coefficient", 0, false, q + 1);
        c[4] = Case("q at the last coefficient", 0, true, q);
        c[5] = Case("q + 1 at the last coefficient", 0, true, q + 1);
    }

    /// The field built from its `be8` coefficients `lanes` under case `k` (the stored form, `PqzCt.packMem`).
    function field(Case memory k, bytes memory lanes) internal pure returns (bytes memory f) {
        bytes memory x = bytes.concat(lanes);
        if (k.lenDelta == 0) {
            uint256 o = k.last ? x.length - 8 : 0;
            bytes8 v = bytes8(uint64(k.value));
            for (uint256 i; i < 8; ++i) {
                x[o + i] = v[i];
            }
        }
        f = PqzCt.packMem(x);
        if (k.lenDelta < 0) {
            assembly ("memory-safe") {
                mstore(f, sub(mload(f), 1))
            }
        } else if (k.lenDelta > 0) {
            f = bytes.concat(f, hex"00");
        }
    }

    /// The error case `k` must raise for a field built by `field`.
    function err(Case memory k, bytes memory lanes) internal pure returns (bytes memory) {
        if (k.lenDelta == 0) return abi.encodeWithSelector(PoolNotCanonical.selector);
        uint256 n = lanes.length / 32 * PqzCt.GROUP;
        return abi.encodeWithSelector(IPqzToken.BadPayload.selector, k.lenDelta < 0 ? n - 1 : n + 1);
    }
}
