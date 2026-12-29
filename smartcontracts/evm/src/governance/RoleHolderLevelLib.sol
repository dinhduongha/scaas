// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IGovernance} from "./IGovernance.sol";
import {GovernanceLib} from "./GovernanceLib.sol";

/// @title The setter and the view of a contract's role-holder level (CTR-GOV-0038), in a linked library.
/// @notice **UNAUDITED.** Reached by `DELEGATECALL` from `GovernanceBaseCore`, which checks the admin and the chain word first and
///         hands in the delay: nothing here reads `msg.sender`, `address(this)` or a delay from storage. The level itself is
///         read at every grant by `GovernanceLib._check`, never at a use.
library RoleHolderLevelLib {
    /// @notice One call by the new value against the level in force (a matured lower included): above it, a raise at once;
    ///         equal, no change; below it, a lower at `now + delay` (`delay` 0: at once), one pending at most. A raise and
    ///         the level in force end a pending lower; a second lower replaces it.
    /// @param delay `max(noticePeriod(), grantDelay)`, at most 30 days, read by the caller now: a later change moves no `eta`
    function set(uint8 level, uint64 delay) public {
        if (level > GovernanceLib.LEVEL_CONTRACT) revert IGovernance.RoleHolderLevelInvalid(level);
        GovernanceLib.GovernanceStorage storage s = GovernanceLib.$();
        (uint8 current, uint8 pending, uint64 eta) = roleHolderLevel();
        if (level < current && delay != 0) {
            eta = uint64(block.timestamp) + delay;
            (s.holderLevel, s.pendingLevel, s.levelEta) = (current, level, eta);
            emit IGovernance.RoleHolderLevelScheduled(level, eta);
            return;
        }
        (s.holderLevel, s.pendingLevel, s.levelEta) = (level, level, 0);
        if (eta != 0) emit IGovernance.RoleHolderLevelCancelled(pending, eta);
        if (level != current) emit IGovernance.RoleHolderLevelSet(current, level);
    }

    /// @notice The level in force and a pending lower with its `eta` (0, 0: none). The entry's own name and selector: a token face
    ///         and the DEX forward `roleHolderLevel()` here (`gen_faces.py`, a row with `lib`).
    function roleHolderLevel() public view returns (uint8 level, uint8 pendingLevel, uint64 eta) {
        GovernanceLib.GovernanceStorage storage s = GovernanceLib.$();
        level = GovernanceLib.levelOf(s);
        if (block.timestamp < s.levelEta) (pendingLevel, eta) = (s.pendingLevel, s.levelEta);
    }

    /// @notice A holder's grant, the token's `grantOf(uint8,bytes32)`: a face forwards it here, so its module A pays for the setter.
    function grantOf(uint8 bit, bytes32 holder) public view returns (IGovernance.Grant memory) {
        return GovernanceLib.$().grants[bit][holder];
    }
}
