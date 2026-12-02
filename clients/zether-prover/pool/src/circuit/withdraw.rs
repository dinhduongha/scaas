// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-30: the withdraw circuits (the spike's relation, review fixes included, plus `poolId` and association). Built
//! here: public amount, `LINEAGE` and `CREATOR` (ZAP-33), with and without association (circuits 0, 2, 4, 6); the hidden
//! amount (ZAP-64) and the auditor link come with their task and are refused until then.
//!
//! Public, in this order: `root, nf, changeLeaf, w, fee, ctx, poolId`, then `aspRoot` with association. Witness: `v,
//! label, nk, ρ, ρ′`, the path and its bits, with association the association path. Constraints: `a = hash2(OWNER, nk,
//! 0)`; `cm = leaf(v, label, hash2(PAIR, a, ρ))` reaches `root` through the path, each bit boolean by its own gate;
//! `index` packed from the bits; `nf = hash2(NF, nk, index + 2^32·poolId)`; `change = v − w − fee` with `w`, `fee`,
//! `change ∈ [0, 2^64)`; `changeLeaf = leaf(change, label, hash2(PAIR, a, ρ′))` (the change note keeps the spender's
//! `a`); with association `hash2(ASSOC, label, 0)` reaches `aspRoot`; one gate on zero wires keeps every selector live.
//! `ctx` is bound as a public input.
//!
//! `CREATOR` (ZAP-33), as above but: the flags `passed` and `x` and `passed2 = passed + x` each boolean by its own gate,
//! `x·passed = 0`; the note's right pair `hash2(T(passed), a, ρ)`, `T(·)` the select of `PAIR` and `PASSED` on the wire;
//! `nf = hash2(NF, ρ, index + 2^32·poolId)`; `owner2 = x ? o2 : a`, `ρ′ = passed ? hash2(RHO, ρ, 0) : ρ′_free`,
//! `changeLeaf = leaf(change, label, hash2(T(passed2), owner2, ρ′))`. Of the four flag constraints any three imply the
//! fourth (`passed2 = passed + x`: two bits with `x·passed = 0` sum to a bit; a bit sum of two bits has a zero product;
//! with `x·passed = 0` and `passed2` a bit, `x = 1` forces `passed = 0` and `x = 0` gives `passed = passed2`, and
//! symmetrically for `x`); the spec keeps all four (F-4, Z-3). UNAUDITED.

use super::gadgets::{self, Poseidon};
use super::CircuitId;
use crate::plonk::cp::Committed;
use crate::poseidon::tag;
use crate::tree::DEPTH;
use ark_bls12_381::Fr;
use ark_ff::{One, Zero};
use jf_relation::{Circuit, CircuitError, PlonkCircuit};

/// The withdraw variant (ZAP-9: `8·hidden + 4·creator + 2·association + link`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Variant {
    pub hidden: bool,
    pub creator: bool,
    pub association: bool,
    pub link: bool,
}

impl Variant {
    pub fn id(self) -> CircuitId {
        CircuitId::Withdraw {
            hidden: self.hidden,
            creator: self.creator,
            association: self.association,
            link: self.link,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WithdrawPublic {
    pub root: Fr,
    pub nf: Fr,
    pub change_leaf: Fr,
    pub w: Fr,
    pub fee: Fr,
    pub ctx: Fr,
    pub pool_id: Fr,
    /// With association only.
    pub asp_root: Fr,
}

impl WithdrawPublic {
    /// The public inputs of variant `v`, in circuit order.
    pub fn inputs(&self, v: Variant) -> Vec<Fr> {
        let mut x = vec![
            self.root,
            self.nf,
            self.change_leaf,
            self.w,
            self.fee,
            self.ctx,
            self.pool_id,
        ];
        if v.association {
            x.push(self.asp_root);
        }
        x
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WithdrawWit {
    pub v: u64,
    pub label: Fr,
    pub nk: Fr,
    pub rho: Fr,
    /// `LINEAGE`: the change note's `ρ′`.
    pub rho2: Fr,
    pub path: [Fr; DEPTH],
    pub index: u32,
    /// With association: the association leaf's path and position (positions free, ZAP-30).
    pub asp_path: [Fr; DEPTH],
    pub asp_index: u32,
    /// `CREATOR`: the note was passed on to its owner (its right pair tagged `PASSED`).
    pub passed: bool,
    /// `CREATOR`: an in-pool transfer (the change note is `o2`'s).
    pub x: bool,
    /// `CREATOR`: the payee's owner `o2` (read at `x = 1`).
    pub o2: Fr,
    /// `CREATOR`: the change secret `ρ′_free` of a note not passed on (ZAP-53 derives it; L3).
    pub rho2_free: Fr,
}

/// What a cheating prover would assign to a value the relation must fix (the spike's E-1, E-2). Only `bit0` is a
/// witness the circuit takes (its boolean gate refuses it); the relation reads none of the others, a mutant that frees
/// the value reads it. Test only (through [`build_cheat`], feature `test-hooks`).
#[derive(Clone, Copy, Debug, Default)]
pub struct Cheat {
    /// The note's owner `a` (the relation: `hash2(OWNER, nk, 0)`).
    pub owner: Option<Fr>,
    /// The level-0 path bit's value (the relation: boolean).
    pub bit0: Option<Fr>,
    /// The index the nullifier is computed from (the relation: the path bits).
    pub index_nf: Option<Fr>,
    /// The change note's owner (the relation: the spender's `a`).
    pub owner2: Option<Fr>,
    /// The label of the association leaf (the relation: the note's label).
    pub assoc_label: Option<Fr>,
    /// `CREATOR`: the `passed` wire's value (the relation: a bit).
    pub passed: Option<Fr>,
    /// `CREATOR`: the `x` wire's value (the relation: a bit).
    pub x: Option<Fr>,
    /// `CREATOR`: the flag the note's tag is computed from (the relation: the `passed` wire).
    pub tag_passed: Option<Fr>,
}

fn bits_of(index: u32) -> [Fr; DEPTH] {
    core::array::from_fn(|h| Fr::from((index >> h) & 1))
}

fn constrain(
    var: Variant,
    pub_: &WithdrawPublic,
    wit: &WithdrawWit,
    cheat: &Cheat,
) -> Result<(PlonkCircuit<Fr>, Vec<Committed>), CircuitError> {
    if var.hidden || var.link {
        return Err(CircuitError::ParameterError(format!(
            "withdraw variant {} is not built yet",
            var.id().id()
        )));
    }
    let mut c = PlonkCircuit::<Fr>::new_turbo_plonk();
    let [root, nf, change_leaf, w, fee, _ctx, pool_id] = [
        pub_.root,
        pub_.nf,
        pub_.change_leaf,
        pub_.w,
        pub_.fee,
        pub_.ctx,
        pub_.pool_id,
    ]
    .map(|x| c.create_public_variable(x));
    let (root, nf, change_leaf, w, fee, pool_id) = (root?, nf?, change_leaf?, w?, fee?, pool_id?);
    _ctx?;
    let asp_root = if var.association {
        Some(c.create_public_variable(pub_.asp_root)?)
    } else {
        None
    };

    let v = c.create_variable(Fr::from(wit.v))?;
    let label = c.create_variable(wit.label)?;
    let nk = c.create_variable(wit.nk)?;
    let rho = c.create_variable(wit.rho)?;
    let mut h = Poseidon::default();
    let zero = c.zero();

    let a = h.hash2(&mut c, tag::OWNER, nk, zero)?;
    // CREATOR's flags: `passed`, `x`, `passed2 = passed + x`, each boolean by its own gate; `x·passed = 0`
    let flags = if var.creator {
        let passed = gadgets::bit(&mut c, cheat.passed.unwrap_or(Fr::from(wit.passed)))?;
        let x = gadgets::bit(&mut c, cheat.x.unwrap_or(Fr::from(wit.x)))?;
        c.mul_gate(x, passed, zero)?;
        let passed2 = c.add(passed, x)?;
        c.enforce_bool(passed2)?;
        Some((passed, x, passed2))
    } else {
        None
    };
    let p = match flags {
        Some((passed, _, _)) => h.hash2_select(&mut c, passed, tag::PAIR, tag::PASSED, a, rho)?,
        None => h.hash2(&mut c, tag::PAIR, a, rho)?,
    };
    let cm = gadgets::leaf(&mut c, &mut h, v, label, p)?;
    let mut bits = bits_of(wit.index);
    if let Some(b) = cheat.bit0 {
        bits[0] = b;
    }
    let (top, bit_vars) = gadgets::path32(&mut c, &mut h, cm, &wit.path, &bits)?;
    c.enforce_equal(top, root)?;

    let index = gadgets::pack_index(&mut c, &bit_vars)?;
    let pos = c.lc(
        &[index, pool_id, zero, zero],
        &[Fr::one(), Fr::from(1u64 << 32), Fr::zero(), Fr::zero()],
    )?;
    let nsec = if var.creator { rho } else { nk };
    let nf_c = h.hash2(&mut c, tag::NF, nsec, pos)?;
    c.enforce_equal(nf_c, nf)?;

    let spent = c.add(w, fee)?;
    let change = c.sub(v, spent)?;
    gadgets::range64(&mut c, w)?;
    gadgets::range64(&mut c, fee)?;
    gadgets::range64(&mut c, change)?;
    let p2 = match flags {
        Some((passed, x, passed2)) => {
            let o2 = c.create_variable(wit.o2)?;
            let owner2 = gadgets::select(&mut c, x, a, o2)?;
            let rho2_free = c.create_variable(wit.rho2_free)?;
            let rho_nx = h.hash2(&mut c, tag::RHO, rho, zero)?;
            let rho2 = gadgets::select(&mut c, passed, rho2_free, rho_nx)?;
            h.hash2_select(&mut c, passed2, tag::PAIR, tag::PASSED, owner2, rho2)?
        }
        None => {
            let rho2 = c.create_variable(wit.rho2)?;
            h.hash2(&mut c, tag::PAIR, a, rho2)?
        }
    };
    let cl = gadgets::leaf(&mut c, &mut h, change, label, p2)?;
    c.enforce_equal(cl, change_leaf)?;

    if let Some(asp_root) = asp_root {
        let al = h.hash2(&mut c, tag::ASSOC, label, zero)?;
        let (atop, _) =
            gadgets::path32(&mut c, &mut h, al, &wit.asp_path, &bits_of(wit.asp_index))?;
        c.enforce_equal(atop, asp_root)?;
    }
    gadgets::selector_exercise(&mut c)?;
    Ok((c, Vec::new()))
}

/// The finalized withdraw circuit of `var` and its committed values (none for the public-amount variants without the
/// auditor link); `None` builds the key generator's witness-free circuit.
pub fn build(
    var: Variant,
    pub_: &WithdrawPublic,
    wit: Option<WithdrawWit>,
) -> Result<(PlonkCircuit<Fr>, Vec<Committed>), CircuitError> {
    let (mut c, cm) = constrain(var, pub_, &wit.unwrap_or_default(), &Cheat::default())?;
    c.finalize_for_arithmetization()?;
    Ok((c, cm))
}

/// Test only: the circuit with one cheating assignment.
#[cfg(feature = "test-hooks")]
pub fn build_cheat(
    var: Variant,
    pub_: &WithdrawPublic,
    wit: WithdrawWit,
    cheat: Cheat,
) -> Result<(PlonkCircuit<Fr>, Vec<Committed>), CircuitError> {
    let (mut c, cm) = constrain(var, pub_, &wit, &cheat)?;
    c.finalize_for_arithmetization()?;
    Ok((c, cm))
}

/// The relation's gate count before padding (ZAP-34, pinned by the tests).
pub fn num_gates(var: Variant) -> Result<usize, CircuitError> {
    constrain(
        var,
        &WithdrawPublic::default(),
        &WithdrawWit::default(),
        &Cheat::default(),
    )
    .map(|(c, _)| c.num_gates())
}
