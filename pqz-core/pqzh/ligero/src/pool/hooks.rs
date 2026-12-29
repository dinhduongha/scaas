// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool relations' cheat witnesses (test-hooks only, never in a production build; PQP-0052, Q3). A cheat changes
//! only a witness value the builder places, never a constraint: the circuit stays the verifier's, so a refused cheat
//! shows that constraint holds, and the mutant that drops it accepts the same proof. A cheat that a gadget's inputs
//! already express (a value passed in) has no variant: the test passes the value. UNAUDITED.

use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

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
    /// ops 9, 10 (L0 review group 13, Fable C-1, E-1): an overdraw carried by the change, its low limb the field element
    /// `change_v` (`q - X`), its high limb 0, the carry 0 (read by mutant `rv13-drop-change-range`'s free limbs)
    ChangeLimb,
    /// step A: an overdraw carried by `w`, its low limb the field element `w` (`q - X`), its high limb 0, the carry 0
    /// (read by mutant `rv13-drop-w-range`'s free limbs)
    WLimb,
    /// op 17: digit 16 of a floor row's amount 1 (read by mutant `bound-high-digit`'s free wire)
    TaxHighDigit,
    /// op 17: a bound row's last carry -1 (read by mutant `bound-end-carry`'s free wire)
    TaxEndCarry,
}

thread_local! {
    static ON: Cell<Option<Cheat>> = const { Cell::new(None) };
}

/// code review round 2 D-3: how many times withdraw opened its assembly of the change's a′‖ρ′ hash input, and whether it
/// is open now; tests/pool_wipe.rs counts the heap allocations made while it is open and requires none
pub static A2R_OPENED: AtomicUsize = AtomicUsize::new(0);
pub static A2R_OPEN: AtomicBool = AtomicBool::new(false);

/// withdraw's a′‖ρ′ assembly opened (`true`) or closed
pub(crate) fn a2r_window(open: bool) {
    if open {
        A2R_OPENED.fetch_add(1, Ordering::SeqCst);
    }
    A2R_OPEN.store(open, Ordering::SeqCst);
}

/// `f` with cheat `c` in force on this thread; the cheat before it is restored on every exit, an unwind too (L0 review
/// group 16, Codex R-15: a drop guard)
pub fn with<R>(c: Cheat, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<Cheat>);
    impl Drop for Restore {
        fn drop(&mut self) {
            ON.with(|x| x.set(self.0));
        }
    }
    let _restore = Restore(ON.with(|x| x.replace(Some(c))));
    f()
}

/// whether cheat `c` is in force
pub(crate) fn on(c: Cheat) -> bool {
    ON.with(|x| x.get()) == Some(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// L0 review group 16 (Codex R-15): a caught unwind out of `with` leaves no cheat on, and a nested `with` restores
    /// the outer cheat
    #[test]
    fn with_restores_after_unwind_and_nesting() {
        with(Cheat::Ak, || {
            assert!(
                with(Cheat::Ivk, || on(Cheat::Ivk)),
                "the control: the inner cheat in force"
            );
            assert!(
                on(Cheat::Ak),
                "the outer cheat restored after the inner with"
            );
        });
        let r = std::panic::catch_unwind(|| with(Cheat::Ak, || panic!("a diagnostic's unwind")));
        assert!(r.is_err());
        assert!(!on(Cheat::Ak), "no cheat left on after a caught unwind");
    }
}
