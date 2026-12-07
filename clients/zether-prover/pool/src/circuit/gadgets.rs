// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Circuit gadgets in Jellyfish's TurboPlonk, promoted from the spike (`research/anonymity/src/circuit.rs`): `hash2`
//! (ZAP-0027), the leaf, booleans by their own gate, the select gadget for any bit, the 64-bit range, the depth-32 path,
//! the index packing and the selector-exercise gate (A-12). UNAUDITED.

use crate::poseidon::{is_full, params, tag, R_F, R_P, T};
use crate::tree::DEPTH;
use ark_bls12_381::Fr;
use ark_ff::{One, Zero};
use jf_relation::constants::GATE_WIDTH;
use jf_relation::gates::{CondSelectGate, Gate};
use jf_relation::{Circuit, CircuitError, PlonkCircuit, Variable};

pub const RANGE_BITS: usize = 64;

/// One Poseidon round output: `out = Σ_i q_hash[i]·w_i^5 + Σ_i q_lc[i]·w_i + q_c`.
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
        Fr::one()
    }
}

/// Every selector but `q_c` set, on five zero wires (A-12): a selector the relation does not use would otherwise
/// commit to the identity, and the verifier's term for it would meet no live point.
#[derive(Clone)]
struct SelectorExerciseGate;

impl Gate<Fr> for SelectorExerciseGate {
    fn name(&self) -> &'static str {
        "SelectorExercise"
    }
    fn q_lc(&self) -> [Fr; GATE_WIDTH] {
        [Fr::one(); GATE_WIDTH]
    }
    fn q_mul(&self) -> [Fr; 2] {
        [Fr::one(); 2]
    }
    fn q_hash(&self) -> [Fr; GATE_WIDTH] {
        [Fr::one(); GATE_WIDTH]
    }
    fn q_o(&self) -> Fr {
        Fr::one()
    }
    fn q_ecc(&self) -> Fr {
        Fr::one()
    }
}

/// One gate on zero wires that keeps every selector commitment live (A-12).
pub fn selector_exercise(c: &mut PlonkCircuit<Fr>) -> Result<(), CircuitError> {
    let z = c.zero();
    c.insert_gate(&[z; GATE_WIDTH + 1], Box::new(SelectorExerciseGate))
}

/// The Poseidon gadget: one constant variable `tag + rc[0]` per domain tag the circuit uses, made on first use.
#[derive(Default)]
pub struct Poseidon {
    tags: [Option<Variable>; 12],
}

impl Poseidon {
    /// `hash2(tag, x, y)` in the circuit: the state is kept after the round constants, so each round output is one
    /// gate with the next round's constant folded into `q_c`; the last round computes word 1 only.
    pub fn hash2(
        &mut self,
        c: &mut PlonkCircuit<Fr>,
        t: u64,
        x: Variable,
        y: Variable,
    ) -> Result<Variable, CircuitError> {
        let tv = self.tag(c, t)?;
        absorb(c, tv, x, y)
    }

    /// `hash2(T(b), x, y)` with `T(b)` the select of the tags `t0` (`b = 0`) and `t1` (`b = 1`) on the wire `b`, whose
    /// booleanity is the caller's gate (ZAP-0033: a select, never a tag computed from a value).
    pub fn hash2_select(
        &mut self,
        c: &mut PlonkCircuit<Fr>,
        b: Variable,
        t0: u64,
        t1: u64,
        x: Variable,
        y: Variable,
    ) -> Result<Variable, CircuitError> {
        let (v0, v1) = (self.tag(c, t0)?, self.tag(c, t1)?);
        let tv = select(c, b, v0, v1)?;
        absorb(c, tv, x, y)
    }

    /// The state word `tag + rc[0]`, one constant per tag.
    fn tag(&mut self, c: &mut PlonkCircuit<Fr>, t: u64) -> Result<Variable, CircuitError> {
        if let Some(v) = self.tags[t as usize] {
            return Ok(v);
        }
        let v = c.create_constant_variable(Fr::from(t) + params().rc[0])?;
        self.tags[t as usize] = Some(v);
        Ok(v)
    }
}

/// The permutation's output word 1 from the state `[tv, x + rc[1], y + rc[2]]`.
fn absorb(
    c: &mut PlonkCircuit<Fr>,
    tv: Variable,
    x: Variable,
    y: Variable,
) -> Result<Variable, CircuitError> {
    let rc = &params().rc;
    let s1 = c.add_constant(x, &rc[1])?;
    let s2 = c.add_constant(y, &rc[2])?;
    hash2_rounds(c, [tv, s1, s2])
}

fn hash2_rounds(c: &mut PlonkCircuit<Fr>, mut s: [Variable; T]) -> Result<Variable, CircuitError> {
    let p = params();
    let rounds = R_F + R_P;
    for r in 0..rounds {
        let full = is_full(r);
        let last = r == rounds - 1;
        // fixed-size scratch, wiped at the round's end: the first rounds hold witness words (review CX2 C-3)
        let mut sv = [Fr::zero(); T];
        for (x, v) in sv.iter_mut().zip(&s) {
            *x = c.witness(*v)?;
        }
        let mut sbox = sv;
        for (i, x) in sbox.iter_mut().enumerate() {
            if full || i == 0 {
                *x = sv[i] * sv[i] * sv[i] * sv[i] * sv[i];
            }
        }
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
        zeroize::Zeroize::zeroize(&mut sv);
        zeroize::Zeroize::zeroize(&mut sbox);
        s = next;
    }
    Ok(s[1])
}

/// `hash2(LEAF, hash2(PAIR, v, label), p)` (ZAP-0028).
pub fn leaf(
    c: &mut PlonkCircuit<Fr>,
    h: &mut Poseidon,
    v: Variable,
    label: Variable,
    p: Variable,
) -> Result<Variable, CircuitError> {
    let l = h.hash2(c, tag::PAIR, v, label)?;
    h.hash2(c, tag::LEAF, l, p)
}

/// A bit: a variable with any witness and its own boolean gate (`b·b = b`), never the library's witness check.
pub fn bit(c: &mut PlonkCircuit<Fr>, value: Fr) -> Result<Variable, CircuitError> {
    let b = c.create_variable(value)?;
    c.enforce_bool(b)?;
    Ok(b)
}

/// `x0 + b·(x1 − x0)`: Jellyfish's `CondSelectGate` (wires `[b, x0, b, x1, y]`) with the witness computed for any `b`,
/// so the booleanity of `b` rests on its own gate.
pub fn select(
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

/// `x ∈ [0, 2^64)`.
pub fn range64(c: &mut PlonkCircuit<Fr>, x: Variable) -> Result<(), CircuitError> {
    c.enforce_in_range(x, RANGE_BITS)
}

/// The depth-32 path from `leaf` up: per level a bit (its own gate), `left = select(b, cur, sib)`, `right = cur + sib −
/// left`, `cur = hash2(NODE, left, right)`. Returns the root and the bits (level 0 first).
pub fn path32(
    c: &mut PlonkCircuit<Fr>,
    h: &mut Poseidon,
    leaf: Variable,
    siblings: &[Fr; DEPTH],
    bits: &[Fr; DEPTH],
) -> Result<(Variable, Vec<Variable>), CircuitError> {
    let zero = c.zero();
    let mut cur = leaf;
    let mut bv = Vec::with_capacity(DEPTH);
    for hgt in 0..DEPTH {
        let sib = c.create_variable(siblings[hgt])?;
        let b = bit(c, bits[hgt])?;
        bv.push(b);
        let left = select(c, b, cur, sib)?;
        let right = c.lc(
            &[cur, sib, left, zero],
            &[Fr::one(), Fr::one(), -Fr::one(), Fr::zero()],
        )?;
        cur = h.hash2(c, tag::NODE, left, right)?;
    }
    Ok((cur, bv))
}

/// `Σ_h 2^h·bits[h]`: one gate for the first four bits, then one per three (11 gates for 32 bits).
pub fn pack_index(c: &mut PlonkCircuit<Fr>, bits: &[Variable]) -> Result<Variable, CircuitError> {
    let pow = |h: usize| Fr::from(1u64 << h);
    let mut acc = c.lc(
        &[bits[0], bits[1], bits[2], bits[3]],
        &[pow(0), pow(1), pow(2), pow(3)],
    )?;
    let zero = c.zero();
    for hgt in (4..bits.len()).step_by(3) {
        let w = |k: usize| bits.get(hgt + k).copied().unwrap_or(zero);
        let q = |k: usize| {
            if hgt + k < bits.len() {
                pow(hgt + k)
            } else {
                Fr::zero()
            }
        };
        acc = c.lc(&[acc, w(0), w(1), w(2)], &[Fr::one(), q(0), q(1), q(2)])?;
    }
    Ok(acc)
}
