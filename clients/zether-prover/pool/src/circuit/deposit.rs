// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-0029, circuit 18: the CP-PLONK deposit. Public, in this order: `leaf, label, ctx`; committed: `v` (row `j`, role
//! 1); witness: `p`. Constraint: `leaf = hash2(LEAF, hash2(PAIR, v, label), p)`; no range check (the transfer's range
//! proof and the Σ link bound `v`). UNAUDITED.

use super::gadgets::{self, Poseidon};
use crate::plonk::cp::{committing_gate, Committed};
use ark_bls12_381::Fr;
use jf_relation::{Circuit, CircuitError, PlonkCircuit};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DepositPublic {
    pub leaf: Fr,
    pub label: Fr,
    pub ctx: Fr,
}

/// A deposit's witness: the note's `v` and right pair `p`. Not `Copy`, wiped on drop, its Debug redacted (review Z-4).
#[derive(Clone, Default, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct DepositWit {
    pub v: u64,
    pub p: Fr,
}

/// Test only (through [`build_cheat`], feature `test-hooks`): one cheating assignment per constraint.
#[derive(Clone, Copy, Debug)]
pub enum Cheat {
    /// The leaf's right pair is another `p` than the public leaf's.
    OtherP(Fr),
    /// The committed value is another than the `v` the leaf uses.
    CommittedValue(Fr),
    /// The label the leaf is hashed from (the relation: the public `label`; Fable FZ-4).
    LeafLabel(Fr),
}

fn constrain(
    pub_: &DepositPublic,
    wit: DepositWit,
    cheat: Option<Cheat>,
) -> Result<(PlonkCircuit<Fr>, Committed), CircuitError> {
    let mut c = PlonkCircuit::<Fr>::new_turbo_plonk();
    let leaf = c.create_public_variable(pub_.leaf)?;
    let label = c.create_public_variable(pub_.label)?;
    let _ctx = c.create_public_variable(pub_.ctx)?;
    let p = match cheat {
        Some(Cheat::OtherP(x)) => x,
        _ => wit.p,
    };
    let v = c.create_variable(Fr::from(wit.v))?;
    let p = c.create_variable(p)?;
    let mut h = Poseidon::default();
    let cm = gadgets::leaf(&mut c, &mut h, v, label, p)?;
    c.enforce_equal(cm, leaf)?;
    gadgets::selector_exercise(&mut c)?;
    let value = match cheat {
        Some(Cheat::CommittedValue(x)) => x,
        _ => Fr::from(wit.v),
    };
    let row = committing_gate(&mut c, v)?;
    Ok((
        c,
        Committed {
            value,
            row,
            role: 1,
        },
    ))
}

/// The finalized deposit circuit and its committed `v`; `None` builds the key generator's witness-free circuit.
pub fn build(
    pub_: &DepositPublic,
    wit: Option<DepositWit>,
) -> Result<(PlonkCircuit<Fr>, Committed), CircuitError> {
    let (mut c, cm) = constrain(pub_, wit.unwrap_or_default(), None)?;
    c.finalize_for_arithmetization()?;
    Ok((c, cm))
}

/// Test only: the circuit with one cheating assignment.
#[cfg(feature = "test-hooks")]
pub fn build_cheat(
    pub_: &DepositPublic,
    wit: DepositWit,
    cheat: Cheat,
) -> Result<(PlonkCircuit<Fr>, Committed), CircuitError> {
    let (mut c, cm) = constrain(pub_, wit, Some(cheat))?;
    c.finalize_for_arithmetization()?;
    Ok((c, cm))
}

/// The relation's gate count before padding (ZAP-0034, pinned by the tests).
pub fn num_gates() -> usize {
    constrain(&DepositPublic::default(), DepositWit::default(), None)
        .map(|(c, _)| c.num_gates())
        .expect("the witness-free deposit circuit builds")
}

impl core::fmt::Debug for DepositWit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DepositWit { .. }")
    }
}
