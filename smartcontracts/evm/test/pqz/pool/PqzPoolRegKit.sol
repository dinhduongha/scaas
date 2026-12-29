// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {IRegulatedToken} from "../../../src/regulated/IRegulatedToken.sol";

/// @notice pqz-pool L2 Task 20: the lists of a kind 12 / 13 token written into its `RegulatedLib` storage. The confidential
///         kinds' mask has no `ALLOWLIST` (bit 8) and the fixture token has no `DENYLIST` beside `KYC`, so the list rows of
///         the hooks (`NotAllowed`, `Denied`) are set in the mirror (`controls`) and `listFlags` directly; the hooks read
///         only those. UNAUDITED.
library PqzPoolRegKit {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    /// `RegulatedLib._STORAGE`: word 0 `complianceRegistry ‖ controls ‖ pausedUntil`, `listFlags` at +7
    uint256 internal constant ROOT = 0xb2c09f76d73c73fd19cb676c5bc2ea2b05d0674d12ed1b6dc6508457a3913d00;
    uint8 internal constant C_ALLOW = 1 << 3;
    uint8 internal constant C_DENY = 1 << 4;
    uint8 internal constant ALLOWED = 1;
    uint8 internal constant DENIED = 2;

    /// `bits` set in `t`'s `controls`.
    function controls(address t, uint8 bits) internal {
        uint256 w = uint256(vm.load(t, bytes32(ROOT)));
        vm.store(t, bytes32(ROOT), bytes32(w | (uint256(bits) << 160)));
    }

    /// `listFlags[a] = f` on `t`.
    function flag(address t, bytes32 a, uint8 f) internal {
        vm.store(t, keccak256(abi.encode(a, ROOT + 7)), bytes32(uint256(f)));
    }

    /// `DENYLIST` on `t` with `a` denied; the hooks' refusal `Denied(a)`.
    function deny(address t, bytes32 a) internal returns (bytes memory) {
        controls(t, C_DENY);
        flag(t, a, DENIED);
        return abi.encodeWithSelector(bytes4(keccak256("Denied(bytes32)")), a);
    }

    /// `ALLOWLIST` on `t`, every account of `keep` allowed, `a` not; the hooks' refusal `NotAllowed(a)`.
    function notAllowed(address t, bytes32 a, bytes32[] memory keep) internal returns (bytes memory) {
        controls(t, C_ALLOW);
        for (uint256 i; i < keep.length; ++i) {
            if (keep[i] != a) flag(t, keep[i], ALLOWED);
        }
        return abi.encodeWithSelector(IRegulatedToken.NotAllowed.selector, a);
    }
}
