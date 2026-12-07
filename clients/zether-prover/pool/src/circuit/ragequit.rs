// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-0031, ZAP-0033: the ragequit circuits, 16 (`LINEAGE`) and 17 (`CREATOR`). Public, in this order: `leaf, index,
//! label, v, nf, poolId, ctx`. `LINEAGE` witness `ask, nk, d, ρ`: ZAP-0028's key chain `ak = hash2(AK, ask, 0)`, `o =
//! hash2(IVK, ak, nk)`, `a = hash2(OWNER, o, d)`; `leaf = hash2(LEAF, hash2(PAIR, v, label), hash2(PAIR, a, ρ))`; `nf
//! = hash2(NF, nk, index + 2^32·poolId)`. `CREATOR` witness `a, ρ, passed` (no key): `passed` boolean by its own gate,
//! `leaf = hash2(LEAF, hash2(PAIR, v, label), hash2(T(passed), a, ρ))` with `T(·)` the select of `PAIR` and `PASSED`
//! on the wire; `nf = hash2(NF, ρ, index + 2^32·poolId)`. One gate on zero wires keeps every selector live; `ctx` is
//! bound as a public input. No committed value: P4's plain prover proves it. UNAUDITED.

use super::gadgets::{self, Poseidon};
use crate::poseidon::tag;
use ark_bls12_381::Fr;
use ark_ff::{One, Zero};
use jf_relation::{Circuit, CircuitError, PlonkCircuit};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RagequitPublic {
    pub leaf: Fr,
    pub index: Fr,
    pub label: Fr,
    pub v: Fr,
    pub nf: Fr,
    pub pool_id: Fr,
    pub ctx: Fr,
}

impl RagequitPublic {
    /// The public inputs in circuit order (ZAP-0031).
    pub fn inputs(&self) -> Vec<Fr> {
        vec![
            self.leaf,
            self.index,
            self.label,
            self.v,
            self.nf,
            self.pool_id,
            self.ctx,
        ]
    }
}

/// A ragequit's witness: `ask`, `nk`, `ρ` or the note's owner. Not `Copy`, wiped on drop, its Debug redacted (review Z-4).
#[derive(Clone, Default, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct RagequitWit {
    /// `LINEAGE`: the key chain's `ask`, `nk` and the diversifier `d`.
    pub ask: Fr,
    pub nk: Fr,
    pub d: Fr,
    pub rho: Fr,
    /// `CREATOR`: the note's owner `a` (no key).
    pub a: Fr,
    /// `CREATOR`: the note was passed on (its right pair tagged `PASSED`).
    pub passed: bool,
}

/// What a cheating prover would assign to a value the relation must fix; only `passed` is a witness the circuit takes
/// (its boolean gate refuses it), the relation reads none of the others, a mutant that frees the value reads it. Test
/// only (through [`build_cheat`], feature `test-hooks`).
#[derive(Clone, Copy, Debug, Default)]
pub struct Cheat {
    /// `LINEAGE`: `ak` (the relation: `hash2(AK, ask, 0)`).
    pub ak: Option<Fr>,
    /// `LINEAGE`: `o` (the relation: `hash2(IVK, ak, nk)`).
    pub ivk: Option<Fr>,
    /// `LINEAGE`: `a` (the relation: `hash2(OWNER, o, d)`).
    pub owner: Option<Fr>,
    /// `LINEAGE`: the `nk` the nullifier is computed from (the relation: the chain's).
    pub nf_nk: Option<Fr>,
    /// `CREATOR`: the secret the nullifier is computed from (the relation: the leaf's `ρ`).
    pub nf_rho: Option<Fr>,
    /// The `v` the leaf is hashed from (the relation: the public `v`).
    pub leaf_v: Option<Fr>,
    /// The `label` the leaf is hashed from (the relation: the public `label`).
    pub leaf_label: Option<Fr>,
    /// The index the nullifier is computed from (the relation: the public `index`).
    pub index_nf: Option<Fr>,
    /// `CREATOR`: the `passed` wire's value (the relation: a bit).
    pub passed: Option<Fr>,
}

fn constrain(
    creator: bool,
    pub_: &RagequitPublic,
    wit: &RagequitWit,
    cheat: &Cheat,
) -> Result<PlonkCircuit<Fr>, CircuitError> {
    let mut c = PlonkCircuit::<Fr>::new_turbo_plonk();
    let pv = pub_
        .inputs()
        .into_iter()
        .map(|x| c.create_public_variable(x))
        .collect::<Result<Vec<_>, _>>()?;
    let (leaf, index, label, v, nf, pool_id) = (pv[0], pv[1], pv[2], pv[3], pv[4], pv[5]);
    let mut h = Poseidon::default();
    let zero = c.zero();
    let rho = c.create_variable(wit.rho)?;
    let (p, nsec) = if creator {
        let a = c.create_variable(wit.a)?;
        let passed = gadgets::bit(&mut c, cheat.passed.unwrap_or(Fr::from(wit.passed)))?;
        let p = h.hash2_select(&mut c, passed, tag::PAIR, tag::PASSED, a, rho)?;
        (p, rho)
    } else {
        let ask = c.create_variable(wit.ask)?;
        let nk = c.create_variable(wit.nk)?;
        let d = c.create_variable(wit.d)?;
        let ak = h.hash2(&mut c, tag::AK, ask, zero)?;
        let o = h.hash2(&mut c, tag::IVK, ak, nk)?;
        let a = h.hash2(&mut c, tag::OWNER, o, d)?;
        let p = h.hash2(&mut c, tag::PAIR, a, rho)?;
        (p, nk)
    };
    let cm = gadgets::leaf(&mut c, &mut h, v, label, p)?;
    c.enforce_equal(cm, leaf)?;
    let pos = c.lc(
        &[index, pool_id, zero, zero],
        &[Fr::one(), Fr::from(1u64 << 32), Fr::zero(), Fr::zero()],
    )?;
    let nf_c = h.hash2(&mut c, tag::NF, nsec, pos)?;
    c.enforce_equal(nf_c, nf)?;
    gadgets::selector_exercise(&mut c)?;
    Ok(c)
}

/// The finalized ragequit circuit (`creator`: circuit 17, else 16); `None` builds the key generator's witness-free
/// circuit.
pub fn build(
    creator: bool,
    pub_: &RagequitPublic,
    wit: Option<RagequitWit>,
) -> Result<PlonkCircuit<Fr>, CircuitError> {
    let mut c = constrain(creator, pub_, &wit.unwrap_or_default(), &Cheat::default())?;
    c.finalize_for_arithmetization()?;
    Ok(c)
}

/// Test only: whether one cheating assignment satisfies the relation.
#[cfg(feature = "test-hooks")]
pub fn satisfied_cheat(
    creator: bool,
    pub_: &RagequitPublic,
    wit: RagequitWit,
    cheat: Cheat,
) -> bool {
    let c = constrain(creator, pub_, &wit, &cheat).expect("the circuit builds");
    c.check_circuit_satisfiability(&pub_.inputs()).is_ok()
}

/// The relation's gate count before padding (ZAP-0034, pinned by the tests).
pub fn num_gates(creator: bool) -> usize {
    constrain(
        creator,
        &RagequitPublic::default(),
        &RagequitWit::default(),
        &Cheat::default(),
    )
    .map(|c| c.num_gates())
    .expect("the witness-free ragequit circuit builds")
}

impl core::fmt::Debug for RagequitWit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RagequitWit { .. }")
    }
}
