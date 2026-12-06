// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The PQZ anonymity pool's core (docs/superpowers/specs/2026-11-30-pqz-anonymity-core.md; controller call 2: a module
//! of `pqzh-ligero`): the pool hash (PQP-10, PQP-11), the note tree (PQP-7) and the
//! constraint builder, its gadgets and the relations (PQP-52). UNAUDITED.

/// whether test-hooks cheat `c` is in force (never in a production build)
macro_rules! cheat {
    ($c:ident) => {{
        #[cfg(feature = "test-hooks")]
        let on = $crate::pool::hooks::on($crate::pool::hooks::Cheat::$c);
        #[cfg(not(feature = "test-hooks"))]
        let on = false;
        on
    }};
}

pub mod cs;
pub mod gadgets;
pub mod hash;
#[cfg(feature = "test-hooks")]
pub mod hooks;
pub mod rel;

pub use hash::*;
