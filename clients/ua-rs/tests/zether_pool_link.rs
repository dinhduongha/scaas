// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether pool L3 Task 1 (ZAP-0074 "Arkworks majors"): under feature `zether` the pool crate `zether-pool` is linked
//! beside `zether-prover`, its test feature `test-hooks` off (scripts/check_test_features.py guards the manifests and
//! the graphs). UNAUDITED.
use scaas_ua::facade::zether_pool;

#[test]
fn pool_crate_linked_without_test_hooks() {
    assert_eq!(zether_pool::pool_crate_version(), "0.1.0");
}
