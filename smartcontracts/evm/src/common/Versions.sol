// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

/// @title The version numbers of a setting whose earlier values stay in state (PFS-0010).
/// @notice **UNAUDITED.** The subject keeps its words, one waiting change with its `eta` (0: none), a `uint16` version (0 before the
///         first words) and a row per version: the words and the time from which they are in force. Every subject takes its
///         numbers here; the words and the rows are its own.
library Versions {
    /// @notice The change would need version 65,536.
    error VersionsExhausted();

    /// @notice The version in force now: the stored one, or the next once the waiting change's `eta` passed.
    function inForce(uint16 stored, uint64 eta) internal view returns (uint16) {
        // no overflow: `next` accepted the waiting change's number
        return eta != 0 && block.timestamp >= eta ? stored + 1 : stored;
    }

    /// @notice A setter's change that waits until `newEta` (0: in force at once), over the stored version and the `eta` it
    ///         replaces. `store` is the version to store, `row` the one row to write, `from` its time. A waiting change that did not
    ///         mature gives its row to this one; a row that was in force is never `row`. `same`: the words are those in force
    ///         already; the call takes no version, `row` is 0 and nothing is written there.
    function next(uint16 stored, uint64 eta, uint64 newEta, bool same)
        internal
        view
        returns (uint16 store, uint16 row, uint64 from)
    {
        store = inForce(stored, eta);
        if (same) return (store, 0, uint64(block.timestamp));
        if (store == type(uint16).max) revert VersionsExhausted();
        row = store + 1;
        (store, from) = newEta == 0 ? (row, uint64(block.timestamp)) : (store, newEta);
    }
}
