// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The withdraw relation of grade Z-c (Zether note §4.3, PQZ note §4.1 / §4.3) in Jellyfish's TurboPlonk.
//! Public inputs, in this order: `root, nf, changeLeaf, w, fee, ctx`. Witness: the note `(v, label, nk, rho)`, its path,
//! the change note's `rho2`. Constraints: `a = hash2(OWNER, nk, 0)`, `cm = leaf(v, label, a, rho)` under `root`,
//! `nf = hash2(NF, nk, index)` (`index` the leaf's position, packed from the path bits), `change = v - w - fee` with
//! `w`, `fee`, `change` in `[0, 2^64)`, `changeLeaf = leaf(change, label, a, rho2)` (the change note stays the
//! spender's: the default of the ruling of 2026-11-30); `ctx` (recipient, amount, relayer, fee) is bound as a public
//! input.

use crate::poseidon::{
    hash2, is_full, params, R_F, R_P, T, TAG_LEAF, TAG_NF, TAG_NODE, TAG_OWNER, TAG_PAIR,
};
use crate::tree::DEPTH;
use ark_bls12_381::Fr;
use ark_ff::{PrimeField, Zero};
use jf_relation::constants::GATE_WIDTH;
use jf_relation::gates::{CondSelectGate, Gate};
use jf_relation::{Circuit, CircuitError, PlonkCircuit, Variable};

pub const RANGE_BITS: usize = 64;

/// One Poseidon round output: `out = sum_i q_hash[i] * w_i^5 + sum_i q_lc[i] * w_i + q_c`.
#[derive(Clone)]
struct PoseidonRoundGate {
    q_hash: [Fr; GATE_WIDTH],
    q_lc: [Fr; GATE_WIDTH],
    q_c: Fr,
}

impl Gate<Fr> for PoseidonRoundGate {
    fn name(&self) -> &'static str {
        "PoseidonRound"
    }
    fn q_hash(&self) -> [Fr; GATE_WIDTH] {
        self.q_hash
    }
    fn q_lc(&self) -> [Fr; GATE_WIDTH] {
        self.q_lc
    }
    fn q_c(&self) -> Fr {
        self.q_c
    }
    fn q_o(&self) -> Fr {
        Fr::from(1u64)
    }
}

/// A gate on five zero wires with `q_hash[3] = q_ecc = 1` (A-12): the relation uses neither selector, so without it
/// both commitments are the identity and the verifier's `w3^5` and `w0 w1 w2 w3 w4` terms meet no live point.
#[derive(Clone)]
struct SelectorExerciseGate;

impl Gate<Fr> for SelectorExerciseGate {
    fn name(&self) -> &'static str {
        "SelectorExercise"
    }
    fn q_hash(&self) -> [Fr; GATE_WIDTH] {
        [Fr::zero(), Fr::zero(), Fr::zero(), Fr::from(1u64)]
    }
    fn q_ecc(&self) -> Fr {
        Fr::from(1u64)
    }
}

/// The Poseidon gadget: one constant variable `tag + rc[0]` per domain tag, made once per circuit.
pub struct Poseidon {
    tags: Vec<Variable>,
}

impl Poseidon {
    pub fn new(c: &mut PlonkCircuit<Fr>) -> Result<Poseidon, CircuitError> {
        let rc0 = params().rc[0];
        let tags = (0..=TAG_NODE)
            .map(|t| c.create_constant_variable(Fr::from(t) + rc0))
            .collect::<Result<_, _>>()?;
        Ok(Poseidon { tags })
    }

    /// `hash2(tag, x, y)` in the circuit: the state is kept after the round constants (`x_i + rc[r][i]`), so each
    /// round output is one gate with the next round's constant folded into `q_c`; the last round computes word 1 only.
    pub fn hash2(
        &self,
        c: &mut PlonkCircuit<Fr>,
        tag: u64,
        x: Variable,
        y: Variable,
    ) -> Result<Variable, CircuitError> {
        let s1 = c.add_constant(x, &params().rc[1])?;
        let s2 = c.add_constant(y, &params().rc[2])?;
        hash2_rounds(c, [self.tags[tag as usize], s1, s2])
    }
}

fn hash2_rounds(c: &mut PlonkCircuit<Fr>, mut s: [Variable; T]) -> Result<Variable, CircuitError> {
    let p = params();
    let rounds = R_F + R_P;
    for r in 0..rounds {
        let full = is_full(r);
        let last = r == rounds - 1;
        let sv: Vec<Fr> = s.iter().map(|v| c.witness(*v)).collect::<Result<_, _>>()?;
        let sbox: Vec<Fr> = (0..T)
            .map(|i| {
                if full || i == 0 {
                    sv[i] * sv[i] * sv[i] * sv[i] * sv[i]
                } else {
                    sv[i]
                }
            })
            .collect();
        let outs: Vec<usize> = if last { vec![1] } else { (0..T).collect() };
        let mut next = s;
        for j in outs {
            let mut q_hash = [Fr::zero(); GATE_WIDTH];
            let mut q_lc = [Fr::zero(); GATE_WIDTH];
            for i in 0..T {
                if full || i == 0 {
                    q_hash[i] = p.mds[j][i];
                } else {
                    q_lc[i] = p.mds[j][i];
                }
            }
            let q_c = if last {
                Fr::zero()
            } else {
                p.rc[(r + 1) * T + j]
            };
            let val: Fr = (0..T).map(|i| p.mds[j][i] * sbox[i]).sum::<Fr>() + q_c;
            let out = c.create_variable(val)?;
            let zero = c.zero();
            c.insert_gate(
                &[s[0], s[1], s[2], zero, out],
                Box::new(PoseidonRoundGate { q_hash, q_lc, q_c }),
            )?;
            next[j] = out;
        }
        s = next;
    }
    Ok(s[1])
}

fn leaf_gadget(
    c: &mut PlonkCircuit<Fr>,
    h: &Poseidon,
    v: Variable,
    label: Variable,
    owner: Variable,
    rho: Variable,
) -> Result<Variable, CircuitError> {
    let l = h.hash2(c, TAG_PAIR, v, label)?;
    let r = h.hash2(c, TAG_PAIR, owner, rho)?;
    h.hash2(c, TAG_LEAF, l, r)
}

/// `x0 + b (x1 - x0)`: Jellyfish's `conditional_select` gate (`CondSelectGate`, wires `[b, x0, b, x1, y]`) with the
/// witness computed for any `b`, so the booleanity of `b` rests on its own gate, never on the witness generator's check.
fn select(
    c: &mut PlonkCircuit<Fr>,
    b: Variable,
    x0: Variable,
    x1: Variable,
) -> Result<Variable, CircuitError> {
    let (bv, v0, v1) = (c.witness(b)?, c.witness(x0)?, c.witness(x1)?);
    let y = c.create_variable(v0 + bv * (v1 - v0))?;
    c.insert_gate(&[b, x0, b, x1, y], Box::new(CondSelectGate))?;
    Ok(y)
}

/// `sum_h 2^h bits[h]`: one gate for the first four bits, then one per three (11 gates for 32 bits).
fn pack_bits(c: &mut PlonkCircuit<Fr>, bits: &[Variable]) -> Result<Variable, CircuitError> {
    let pow = |h: usize| Fr::from(1u64 << h);
    let mut acc = c.lc(
        &[bits[0], bits[1], bits[2], bits[3]],
        &[pow(0), pow(1), pow(2), pow(3)],
    )?;
    let zero = c.zero();
    for h in (4..bits.len()).step_by(3) {
        let w = |k: usize| bits.get(h + k).copied().unwrap_or(zero);
        let q = |k: usize| {
            if h + k < bits.len() {
                pow(h + k)
            } else {
                Fr::zero()
            }
        };
        acc = c.lc(
            &[acc, w(0), w(1), w(2)],
            &[Fr::from(1u64), q(0), q(1), q(2)],
        )?;
    }
    Ok(acc)
}

/// The native leaf: `hash2(LEAF, hash2(PAIR, v, label), hash2(PAIR, owner, rho))`.
pub fn leaf(v: Fr, label: Fr, owner: Fr, rho: Fr) -> Fr {
    hash2(
        TAG_LEAF,
        hash2(TAG_PAIR, v, label),
        hash2(TAG_PAIR, owner, rho),
    )
}

pub fn owner(nk: Fr) -> Fr {
    hash2(TAG_OWNER, nk, Fr::zero())
}

/// The nullifier binds the note's position (F-2): two leaves with one opening have two nullifiers.
pub fn nullifier(nk: Fr, index: u64) -> Fr {
    hash2(TAG_NF, nk, Fr::from(index))
}

/// What a cheating prover would assign to a variable the relation must fix (E-1, E-2). The relation reads none of
/// them: each negative test sets one and requires the circuit to refuse; a mutant that frees the variable reads it.
#[derive(Clone, Default)]
pub struct Cheat {
    /// the change note's owner (E-2's default: the change note's owner is the spender's `a`)
    pub owner2: Option<Fr>,
    /// the `nk` the nullifier is computed from (the relation: the note's own `nk`)
    pub nk_nf: Option<Fr>,
    /// the index the nullifier is computed from (the relation: the path bits)
    pub index_nf: Option<Fr>,
    /// the note's owner `a` (the relation: `hash2(OWNER, nk, 0)`)
    pub owner: Option<Fr>,
    /// the value of the level-0 path bit (the relation: boolean)
    pub bit0: Option<Fr>,
    /// the change note's label (the relation: the spent note's label)
    pub label2: Option<Fr>,
}

#[derive(Clone)]
pub struct WithdrawWitness {
    pub v: u64,
    pub label: Fr,
    pub nk: Fr,
    pub rho: Fr,
    pub rho2: Fr,
    pub cheat: Cheat,
    pub path: [Fr; DEPTH],
    pub bits: [bool; DEPTH],
    pub root: Fr,
    pub w: u64,
    pub fee: u64,
    pub ctx: Fr,
}

impl WithdrawWitness {
    /// The leaf's position: the path bits, bit `h` = level `h`.
    pub fn index(&self) -> u64 {
        (0..DEPTH).map(|h| (self.bits[h] as u64) << h).sum()
    }

    pub fn change(&self) -> Fr {
        Fr::from(self.v) - Fr::from(self.w) - Fr::from(self.fee)
    }

    pub fn change_leaf(&self) -> Fr {
        leaf(self.change(), self.label, owner(self.nk), self.rho2)
    }

    /// The public inputs in circuit order: `root, nf, changeLeaf, w, fee, ctx`.
    pub fn public_inputs(&self) -> [Fr; 6] {
        [
            self.root,
            nullifier(self.nk, self.index()),
            self.change_leaf(),
            Fr::from(self.w),
            Fr::from(self.fee),
            self.ctx,
        ]
    }
}

/// Build and finalize the withdraw circuit for `wit` (the public inputs from `wit.public_inputs()`).
pub fn build(wit: &WithdrawWitness) -> Result<PlonkCircuit<Fr>, CircuitError> {
    let mut c = constrain(wit, wit.public_inputs())?;
    c.finalize_for_arithmetization()?;
    Ok(c)
}

/// The withdraw circuit before padding (its gate count is the relation's), with the public inputs `pi` (a test sets
/// them apart from the witness to show each constraint holds).
pub fn constrain(wit: &WithdrawWitness, pi: [Fr; 6]) -> Result<PlonkCircuit<Fr>, CircuitError> {
    let mut c = PlonkCircuit::<Fr>::new_turbo_plonk();
    let [root, nf, change_leaf, w, fee, _ctx] =
        pi.map(|x| c.create_public_variable(x)).map(Result::unwrap);

    let v = c.create_variable(Fr::from(wit.v))?;
    let label = c.create_variable(wit.label)?;
    let nk = c.create_variable(wit.nk)?;
    let rho = c.create_variable(wit.rho)?;
    let rho2 = c.create_variable(wit.rho2)?;

    let ph = Poseidon::new(&mut c)?;
    let zero = c.zero();
    let a = ph.hash2(&mut c, TAG_OWNER, nk, zero)?;
    let mut cur = leaf_gadget(&mut c, &ph, v, label, a, rho)?;
    let minus_one = -Fr::from(1u64);
    let mut bits = Vec::with_capacity(DEPTH);
    for h in 0..DEPTH {
        let sib = c.create_variable(wit.path[h])?;
        let b: Variable = c.create_boolean_variable(wit.bits[h])?.into();
        bits.push(b);
        let left = select(&mut c, b, cur, sib)?;
        // right = cur + sib - left, one gate
        let right = c.lc(
            &[cur, sib, left, zero],
            &[Fr::from(1u64), Fr::from(1u64), minus_one, Fr::zero()],
        )?;
        cur = ph.hash2(&mut c, TAG_NODE, left, right)?;
    }
    c.enforce_equal(cur, root)?;

    let index = pack_bits(&mut c, &bits)?;
    let nf_c = ph.hash2(&mut c, TAG_NF, nk, index)?;
    c.enforce_equal(nf_c, nf)?;

    let spent = c.add(w, fee)?;
    let change = c.sub(v, spent)?;
    c.enforce_in_range(w, RANGE_BITS)?;
    c.enforce_in_range(fee, RANGE_BITS)?;
    c.enforce_in_range(change, RANGE_BITS)?;
    // the change note belongs to the spender (E-2 default): no in-pool transfer to another owner
    let cl = leaf_gadget(&mut c, &ph, change, label, a, rho2)?;
    c.enforce_equal(cl, change_leaf)?;
    c.insert_gate(&[zero; GATE_WIDTH + 1], Box::new(SelectorExerciseGate))?;
    Ok(c)
}

/// The context word: `uint256(keccak256(abi.encode(recipient, w, relayer, fee))) mod r`.
pub fn ctx(recipient: [u8; 20], w: u64, relayer: [u8; 20], fee: u64) -> Fr {
    use sha3::{Digest, Keccak256};
    let mut b = [0u8; 128];
    b[12..32].copy_from_slice(&recipient);
    b[56..64].copy_from_slice(&w.to_be_bytes());
    b[76..96].copy_from_slice(&relayer);
    b[120..128].copy_from_slice(&fee.to_be_bytes());
    Fr::from_be_bytes_mod_order(&Keccak256::digest(b))
}
