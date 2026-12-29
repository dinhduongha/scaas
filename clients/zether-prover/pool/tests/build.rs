// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The crate builds and links (plan 2026-12-02-zether-anonymity-l0, Task 1).

#[test]
fn version_is_set() {
    assert!(!zether_pool::version().is_empty());
}
