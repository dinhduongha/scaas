// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The PQZ anonymity pool's core (docs/superpowers/specs/2026-11-30-pqz-anonymity-core.md; controller call 2: a module
//! of `pqzh-ligero`): the pool hash (PQP-10, PQP-11), the note tree (PQP-7) and the
//! constraint builder (PQP-52). UNAUDITED.

pub mod cs;
pub mod gadgets;
pub mod hash;
#[cfg(feature = "test-hooks")]
pub mod hooks;

pub use hash::*;
