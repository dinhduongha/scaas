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
    /// op 9 (Task 10): `ask` placed as another value, `ak` the true `H_13(ask)` (Codex L0 C-7)
    Ak,
    /// `o` another value than `C_14(ak, nk)`, the address built from it
    Ivk,
    /// `a` another value than `C_3(o, d_k)`, the note built with it
    Addr,
    /// the nullifier's `nk` another value than the chain's
    NfNk,
    /// the nullifier's index one more than the path's (read by mutant `w-drop-idx`'s free index)
    NfIdx,
    /// the association path's level-0 bit holding 2
    AspBit,
    /// the spent note's `p` another value than `C_7(a, ρ)`
    SpentP,
    /// the change's `p′` another value than `C_7(a′, ρ′)`
    ChangeP,
    /// the change owner another address (read by mutant `w-drop-owner`'s free owner)
    Owner2,
    /// the change flag `β′ = 1` (read by mutant `w-drop-beta-prime`'s free flag)
    BetaPrimeOne,
    /// the link's `n` one more than the label's deposit number
    LinkLabel,
    /// `conserve`'s carry `m` (the addends' count)
    CarryM,
    /// `conserve`'s carry the field element that makes the high equation hold (the spike's `carry_cheat`)
    CarryField,
    /// op 9 under `C1` (Task 11): the change's witness bit `x = 2`
    X2,
    /// the output flag `β′` one more than `β + x`
    BetaPrimeFlag,
    /// a kept change's owner another address than `a`
    KeptOwner,
    /// `ρ′` another value than `H_8(ρ)`
    RhoNext,
    /// a first pass's `ρ′` under bare `π` (no salt)
    H8BarePi,
    /// the memo pad over the nullifier of the next index (read by mutant `c-pad-free-nf`'s free wire)
    PadNf,
    /// op 8 (Task 12): the leaf's value one more than the digits' (read by mutant `ni-drop-cm-digits`'s free limbs)
    CmValue,
    /// ops 10, 11 (Task 13): the auditor leg's `r` with `r_0 + 1` (read by mutants `h-two-r`, `no-two-r`'s second `r`)
    SharedR,
    /// op 10: the conservation's `w` one less than the digits' (read by mutant `h-drop-w-conserve`'s free limbs)
    WConserve,
    /// a big group's slack from its full rows alone, L3's remainder left over the norm
    L3Rest,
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
