// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool relations' cheat witnesses (test-hooks only, never in a production build; PQP-52, Q3). A cheat changes
//! only a witness value the builder places, never a constraint: the circuit stays the verifier's, so a refused cheat
//! shows that constraint holds, and the mutant that drops it accepts the same proof. A cheat that a gadget's inputs
//! already express (a value passed in) has no variant: the test passes the value. UNAUDITED.

use std::cell::Cell;

/// one witness change per constraint that a gadget's inputs cannot express (Tasks 10-14 add theirs)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cheat {
    /// `path32`: level 0's selection copy holds `1 - bit`, unbound from its bit (the spike's `DropSel`)
    PathSel,
}

thread_local! {
    static ON: Cell<Option<Cheat>> = const { Cell::new(None) };
}

/// `f` with cheat `c` in force on this thread
pub fn with<R>(c: Cheat, f: impl FnOnce() -> R) -> R {
    let before = ON.with(|x| x.replace(Some(c)));
    let r = f();
    ON.with(|x| x.set(before));
    r
}

/// whether cheat `c` is in force
pub(crate) fn on(c: Cheat) -> bool {
    ON.with(|x| x.get()) == Some(c)
}
