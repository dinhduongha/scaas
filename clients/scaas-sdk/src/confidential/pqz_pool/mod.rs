// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The PQZ pool in the SDK (PQZ anonymity L4; PQP-0117). The SDK derives no key, opens no delivery and computes no root: every
//! one is `scaas-ua`'s. PQZ ≠ Zether. UNAUDITED.
//!
//! The calls that take or give an `Arc<PqzAnonViewKey>` or an `Arc<AnonReceive>` stand in `impl super::super::Confidential`: the Dart
//! generator puts a handle in the module of the first function that names it, sorted by the impl's text, and by this text that is the
//! binding's own `crate::api`; by a shorter one it is a module of this private one, which the generated code cannot name.

pub(crate) mod ask;
pub(crate) mod asp;
pub(crate) mod audit;
pub(crate) mod auth;
pub(crate) mod availability;
// no caller yet: a carrier's steps over a stored request (PQP-0096)
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod carrier;
pub(crate) mod complete;
pub(crate) mod cosign;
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
pub(crate) mod learns;
pub(crate) mod lines;
pub(crate) mod link_again;
pub(crate) mod ops;
pub(crate) mod owed;
pub(crate) mod pages;
mod paid_second;
pub(crate) mod price;
pub(crate) mod public;
pub(crate) mod ragequit;
pub(crate) mod receive;
pub(crate) mod records;
pub(crate) mod relay;
pub(crate) mod request;
pub(crate) mod resend;
#[cfg(all(test, feature = "vectors"))]
mod rows_tests;
pub(crate) mod scan;
#[cfg(all(test, feature = "vectors"))]
#[path = "second_tests.rs"]
mod second;
#[cfg(all(test, feature = "vectors"))]
mod second_read_tests;
pub(crate) mod spend;
pub(crate) mod tax;
pub(crate) mod tax_pay;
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
