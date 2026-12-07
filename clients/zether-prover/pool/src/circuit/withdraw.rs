// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-0030: the withdraw circuits (the spike's relation, review fixes included, plus `poolId` and association), all 16
//! variants of ZAP-0009: `LINEAGE` or `CREATOR` (ZAP-0033), public or hidden amount (ZAP-0064), with or without association
//! and the auditor link's committed `label` (ZAP-0040).
//!
//! Public, in this order: `root, nf, changeLeaf, w, fee, ctx, poolId`, then `aspRoot` with association. Witness: `v,
//! label, ask, nk, d, ρ, ρ′`, the path and its bits, with association the association path. Constraints: ZAP-0028's key
//! chain `ak = hash2(AK, ask, 0)`, `o = hash2(IVK, ak, nk)`, `a = hash2(OWNER, o, d)` (`d` a free field word,
//! controller call 22); `cm = leaf(v, label, hash2(PAIR, a, ρ))` reaches `root` through the path, each bit boolean by its own gate;
//! `index` packed from the bits; `nf = hash2(NF, nk, index + 2^32·poolId)`; `change = v − w − fee` with `w`, `fee`,
//! `change ∈ [0, 2^64)`; `changeLeaf = leaf(change, label, hash2(PAIR, a, ρ′))` (the change note keeps the spender's
//! `a`); with association `hash2(ASSOC, label, 0)` reaches `aspRoot`; one gate on zero wires keeps every selector live.
//! `ctx` is bound as a public input.
//!
//! `CREATOR` (ZAP-0033), as above but: the flags `passed` and `x` and `passed2 = passed + x` each boolean by its own gate,
//! `x·passed = 0`; the note's right pair `hash2(T(passed), a, ρ)`, `T(·)` the select of `PAIR` and `PASSED` on the wire;
//! `nf = hash2(NF, ρ, index + 2^32·poolId)`; `owner2 = x ? a2 : a`, `ρ′ = passed ? hash2(RHO, ρ, 0) : ρ′_free`,
//! `changeLeaf = leaf(change, label, hash2(T(passed2), owner2, ρ′))`. Of the four flag constraints any three imply the
//! fourth (`passed2 = passed + x`: two bits with `x·passed = 0` sum to a bit; a bit sum of two bits has a zero product;
//! with `x·passed = 0` and `passed2` a bit, `x = 1` forces `passed = 0` and `x = 0` gives `passed = passed2`, and
//! symmetrically for `x`); the spec keeps all four (F-4, Z-3).
//!
//! Hidden amount (ZAP-0064): `wMemo` in `w`'s public place, `w` a witness, still in `[0, 2^64)`, and `wMemo = w +
//! hash2(WMEMO, nsec, changeLeaf)` with `nsec` the nullifier's secret (`nk`, or `ρ` under `CREATOR`) and the public
//! `changeLeaf`. Committed values (ZAP-0038, controller call 10), their committing gates placed last in this order: `w`
//! (hidden; role 2), then `label` (the auditor link; role 3). UNAUDITED.

use super::gadgets::{self, Poseidon};
use super::CircuitId;
use crate::plonk::cp::{committing_gate, Committed};
use crate::poseidon::tag;
use crate::tree::DEPTH;
use ark_bls12_381::Fr;
use ark_ff::{One, Zero};
use jf_relation::{Circuit, CircuitError, PlonkCircuit};

/// The withdraw variant (ZAP-0009: `8·hidden + 4·creator + 2·association + link`).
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
    /// The public amount (public-amount variants).
    pub w: Fr,
    /// `wMemo = w + hash2(WMEMO, nsec, changeLeaf)` (hidden variants, in `w`'s place).
    pub wmemo: Fr,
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
            if v.hidden { self.wmemo } else { self.w },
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

/// A withdraw's witness: the spend key `ask`, `nk`, `ρ` and the change secrets. Not `Copy`, wiped on drop, its Debug redacted (review Z-4).
#[derive(Clone, Default, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct WithdrawWit {
    pub v: u64,
    /// Hidden variants: the amount `w` (committed, role 2).
    pub w: u64,
    pub label: Fr,
    /// The spend key `ask` (ZAP-0028: `ak = hash2(AK, ask, 0)`).
    pub ask: Fr,
    /// The diversifier `d` of the note's address.
    pub d: Fr,
    pub nk: Fr,
    pub rho: Fr,
    /// `LINEAGE`: the change note's `ρ′`.
    pub rho2: Fr,
    pub path: [Fr; DEPTH],
    pub index: u32,
    /// With association: the association leaf's path and position (positions free, ZAP-0030).
    pub asp_path: [Fr; DEPTH],
    pub asp_index: u32,
    /// `CREATOR`: the note was passed on to its owner (its right pair tagged `PASSED`).
    pub passed: bool,
    /// `CREATOR`: an in-pool transfer (the change note is `a2`'s).
    pub x: bool,
    /// `CREATOR`: the payee's address `a2` (ZAP-0033: an address `a_k`, never an incoming key `o`; Fable FZ-10),
    /// read at `x = 1`.
    pub a2: Fr,
    /// `CREATOR`: the change secret `ρ′_free` of a note not passed on (ZAP-0053 derives it; L3).
    pub rho2_free: Fr,
}

/// What a cheating prover would assign to a value the relation must fix (the spike's E-1, E-2). Only `bit0` is a
/// witness the circuit takes (its boolean gate refuses it); the relation reads none of the others, a mutant that frees
/// the value reads it. Test only (through [`build_cheat`], feature `test-hooks`).
#[derive(Clone, Copy, Debug, Default)]
pub struct Cheat {
    /// The note's owner `a` (the relation: `hash2(OWNER, o, d)`).
    pub owner: Option<Fr>,
    /// The spend authority `ak` (the relation: `hash2(AK, ask, 0)`).
    pub ak: Option<Fr>,
    /// The incoming key `o` (the relation: `hash2(IVK, ak, nk)`).
    pub ivk: Option<Fr>,
    /// `LINEAGE`: the `nk` the nullifier is computed from (the relation: the chain's `nk`).
    pub nf_nk: Option<Fr>,
    /// The change leaf's value (the relation: the range-checked `change = v − w − fee`).
    pub change_value: Option<Fr>,
    /// The change leaf's `label` (the relation: the note's).
    pub change_label: Option<Fr>,
    /// The `v` of the equation `change = v − w − fee` (the relation: the leaf's `v`).
    pub note_v: Option<Fr>,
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
    /// `CREATOR`: the flag the change leaf's tag is computed from (the relation: the `passed2` wire).
    pub tag_passed2: Option<Fr>,
    /// Hidden: the `w` wire's value (the relation: `< 2^64`).
    pub w: Option<Fr>,
    /// Hidden: the secret `wMemo`'s mask is keyed by (the relation: the nullifier's secret).
    pub wmemo_nsec: Option<Fr>,
    /// Hidden: the change leaf `wMemo`'s mask is keyed by (the relation: the public `changeLeaf`).
    pub wmemo_leaf: Option<Fr>,
    /// Hidden: the `w` `wMemo` carries (the relation: the `w` wire's value, the committed one).
    pub wmemo_w: Option<Fr>,
    /// Hidden: the committed `w` (the relation: the `w` wire's value).
    pub committed_w: Option<Fr>,
    /// Link: the committed `label` (the relation: the `label` wire's value).
    pub committed_label: Option<Fr>,
}

fn bits_of(index: u32) -> [Fr; DEPTH] {
    core::array::from_fn(|h| Fr::from((index >> h) & 1))
}

fn constrain(
    var: Variant,
    pub_: &WithdrawPublic,
    wit: &WithdrawWit,
    cheat: &Cheat,
    commit: bool,
) -> Result<(PlonkCircuit<Fr>, Vec<Committed>), CircuitError> {
    let mut c = PlonkCircuit::<Fr>::new_turbo_plonk();
    // ZAP-0030 / ZAP-0064's order: `root, nf, changeLeaf, w` (or `wMemo`), `fee, ctx, poolId`, then `aspRoot`
    let pv = pub_
        .inputs(var)
        .into_iter()
        .map(|x| c.create_public_variable(x))
        .collect::<Result<Vec<_>, _>>()?;
    let (root, nf, change_leaf, w_or_memo, fee, pool_id) =
        (pv[0], pv[1], pv[2], pv[3], pv[4], pv[6]);
    let asp_root = var.association.then(|| pv[7]);

    let v = c.create_variable(Fr::from(wit.v))?;
    let label = c.create_variable(wit.label)?;
    let ask = c.create_variable(wit.ask)?;
    let nk = c.create_variable(wit.nk)?;
    let d = c.create_variable(wit.d)?;
    let rho = c.create_variable(wit.rho)?;
    let w_value = cheat.w.unwrap_or(Fr::from(wit.w));
    let w = if var.hidden {
        c.create_variable(w_value)?
    } else {
        w_or_memo
    };
    let mut h = Poseidon::default();
    let zero = c.zero();

    // ZAP-0028's key chain: `ak`, `o`, the address `a`
    let ak = h.hash2(&mut c, tag::AK, ask, zero)?;
    let o = h.hash2(&mut c, tag::IVK, ak, nk)?;
    let a = h.hash2(&mut c, tag::OWNER, o, d)?;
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
            let a2 = c.create_variable(wit.a2)?;
            let owner2 = gadgets::select(&mut c, x, a, a2)?;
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
    if var.hidden {
        let mask = h.hash2(&mut c, tag::WMEMO, nsec, change_leaf)?;
        let memo = c.add(w, mask)?;
        c.enforce_equal(memo, w_or_memo)?;
    }

    if let Some(asp_root) = asp_root {
        let al = h.hash2(&mut c, tag::ASSOC, label, zero)?;
        let (atop, _) =
            gadgets::path32(&mut c, &mut h, al, &wit.asp_path, &bits_of(wit.asp_index))?;
        c.enforce_equal(atop, asp_root)?;
    }
    gadgets::selector_exercise(&mut c)?;

    let mut committed = Vec::new();
    if var.hidden && commit {
        let value = cheat.committed_w.unwrap_or(w_value);
        let row = committing_gate(&mut c, w)?;
        committed.push(Committed {
            value,
            row,
            role: 2,
        });
    }
    if var.link && commit {
        let value = cheat.committed_label.unwrap_or(wit.label);
        let row = committing_gate(&mut c, label)?;
        committed.push(Committed {
            value,
            row,
            role: 3,
        });
    }
    Ok((c, committed))
}

/// The finalized withdraw circuit of `var` and its committed values (`w` when hidden, then `label` with the auditor
/// link; none for the public-amount variants without it); `None` builds the key generator's witness-free circuit.
pub fn build(
    var: Variant,
    pub_: &WithdrawPublic,
    wit: Option<WithdrawWit>,
) -> Result<(PlonkCircuit<Fr>, Vec<Committed>), CircuitError> {
    let (mut c, cm) = constrain(var, pub_, &wit.unwrap_or_default(), &Cheat::default(), true)?;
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
    let (mut c, cm) = constrain(var, pub_, &wit, &cheat, true)?;
    c.finalize_for_arithmetization()?;
    Ok((c, cm))
}

/// Test only: whether one assignment satisfies the relation, the committing gates left out (they tie the CP column,
/// which a satisfiability check cannot see; the committed-wire cheats prove and verify instead).
#[cfg(feature = "test-hooks")]
pub fn relation_satisfied(
    var: Variant,
    pub_: &WithdrawPublic,
    wit: WithdrawWit,
    cheat: Cheat,
) -> bool {
    let (c, _) = constrain(var, pub_, &wit, &cheat, false).expect("the circuit builds");
    c.check_circuit_satisfiability(&pub_.inputs(var)).is_ok()
}

/// The relation's gate count before padding (ZAP-0034, pinned by the tests).
pub fn num_gates(var: Variant) -> Result<usize, CircuitError> {
    constrain(
        var,
        &WithdrawPublic::default(),
        &WithdrawWit::default(),
        &Cheat::default(),
        true,
    )
    .map(|(c, _)| c.num_gates())
}

impl core::fmt::Debug for WithdrawWit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("WithdrawWit { .. }")
    }
}
