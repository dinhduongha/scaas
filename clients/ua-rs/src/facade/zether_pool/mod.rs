// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The Zether pool facade (feature `zether`; plan 2026-12-09-zether-anonymity-l3, spec 2026-11-30-zether-anonymity-ua-rs):
//! `ua-rs` holds the keys and gives the ABI; every circuit, transcript and relation stays in the pool crate `zether-pool`
//! (arkworks 0.5) and in `zether-prover` (arkworks 0.6). The two exchange bytes only: no arkworks type reaches this
//! module's surface (ZAP-0074). Zether ≠ PQZ. UNAUDITED.

pub mod cmd;
pub mod keys;
pub mod link;
pub mod published;
pub mod ragequit;
pub mod tree;
pub mod typed;
pub mod wire;

/// The pool crate's version, as linked (Task 1: the link under feature `zether`).
pub fn pool_crate_version() -> &'static str {
    zether_pool::version()
}
