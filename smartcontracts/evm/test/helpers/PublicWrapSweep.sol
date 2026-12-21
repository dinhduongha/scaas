// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";

/// Spec §10 test 10f's rule over a sweep of `createPublicWraps` at ascending gas limits (PWR-0005, PWR-0013), one outcome
/// at a time: a refusal is `ProbeGasLow` or `PublicWrapGasLow` only, never an out-of-gas revert, never above a limit that
/// created; `ProbeGasLow` only below the first `PublicWrapGasLow`; a creation makes k >= 1 places in order (d = 0, 2, 6),
/// k non-decreasing. `step` answers the first fault, or "" — so a test can show the rule failing on a control fixture.
library PublicWrapSweep {
    struct Seen {
        bool created;
        bool gasLow;
        uint256 k;
    }

    function step(Seen memory s, bool ok, bytes memory ret) internal pure returns (string memory) {
        if (!ok) {
            if (s.created) return "a refusal above a creating limit";
            if (ret.length < 4) return "an out-of-gas revert";
            bytes4 e = bytes4(ret);
            if (e == IOpenFactory.PublicWrapGasLow.selector) {
                s.gasLow = true;
                return "";
            }
            if (e == IOpenFactory.ProbeGasLow.selector) {
                return s.gasLow ? "ProbeGasLow above PublicWrapGasLow" : "";
            }
            return "another revert";
        }
        address[3] memory a = abi.decode(ret, (address[3]));
        uint256 n;
        for (uint256 i; i < 3; ++i) {
            if (a[i] != address(0)) {
                if (n != i) return "a place created after one skipped";
                ++n;
            }
        }
        if (n == 0) return "a success that created nothing";
        if (n < s.k) return "k decreased";
        (s.created, s.k) = (true, n);
        return "";
    }
}
