// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The PQZ pool in the SDK (PQZ anonymity L4; PQP-0117). The SDK derives no key, opens no delivery and computes no root: every
//! one is `scaas-ua`'s. PQZ ≠ Zether. UNAUDITED.

pub(crate) mod ask;
pub(crate) mod asp;
pub(crate) mod audit;
pub(crate) mod availability;
// no caller yet: the custody and carrier calls (L6 Tasks 20 and 21)
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod carrier;
pub(crate) mod complete;
// no caller yet: the custody and carrier calls (L6 Tasks 20 and 21)
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod custody;
pub(crate) mod deposit;
pub(crate) mod door;
pub(crate) mod facts;
#[cfg(test)]
mod fixture;
pub(crate) mod gas;
pub(crate) mod handoff;
pub(crate) mod hidden;
pub(crate) mod kept;
pub(crate) mod keys;
pub(crate) mod lines;
pub(crate) mod ops;
pub(crate) mod owed;
pub(crate) mod pages;
pub(crate) mod price;
pub(crate) mod public;
pub(crate) mod ragequit;
pub(crate) mod receive;
pub(crate) mod records;
pub(crate) mod relay;
pub(crate) mod request;
#[cfg(all(test, feature = "vectors"))]
mod rows_tests;
pub(crate) mod scan;
pub(crate) mod spend;
// no caller yet: the taxed route out of the pool (OPL-0010)
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod tax;
pub(crate) mod tip;
#[cfg(all(test, feature = "vectors"))]
#[path = "trace_tests.rs"]
mod trace;
pub(crate) mod tries;
pub(crate) mod verifier;
pub(crate) mod viewkey;
pub(crate) mod withdraw;
#[cfg(all(test, feature = "vectors"))]
#[path = "world_tests.rs"]
mod world;
#[cfg(all(test, feature = "vectors"))]
mod written;
