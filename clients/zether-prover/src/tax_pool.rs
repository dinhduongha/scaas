// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The range proofs of the pool's taxed credit and its merged check (spec 2026-12-22-zether-pool-taxed-payment, ZPX-0005), for
//! `zether-pool`, whose Σ link they stand on. That crate is on arkworks 0.5: points and scalars cross as EIP-2537 and 32-byte
//! big-endian bytes, the transcript as its state. One curve, the pool's. UNAUDITED.

use std::sync::OnceLock;

use zeroize::Zeroizing;

use crate::bulletproofs::{self as bp, nz_challenge, Gens, RangeProof};
use crate::curve::{decode_point, decode_scalar, encode_point, encode_scalar, Bls12381, Fr};
use crate::nonce::Nonces;
use crate::tax::{Block, Check};
use crate::tax_proof::Fold;
use crate::transcript::Transcript;
use crate::ZError;

type C = Bls12381;

/// The slot of `G` in a [`LinkFold`]'s terms.
pub const SLOT_G: usize = 0;
/// The slot of `Hb`.
pub const SLOT_HB: usize = 1;
/// The slot of the first of [`LinkFold::points`].
pub const SLOT_POINTS: usize = 2;

fn gens() -> &'static Gens<C> {
    static T: OnceLock<Gens<C>> = OnceLock::new();
    T.get_or_init(Gens::wide)
}

/// `Hb`, the second base of every `V_j` (zether.md §4).
pub fn hb() -> [u8; 128] {
    encode_point::<C>(&gens().h).try_into().expect("128 bytes")
}

/// The length of `block`'s range proofs ([`prove_ranges`]), so that a reader refuses another length before it reads them.
pub fn range_proofs_len(block: &Block) -> Result<usize, ZError> {
    let ranges = block.pool_ranges()?;
    Ok(ranges
        .iter()
        .map(|r| RangeProof::<C>::wire_len(r.width))
        .sum())
}

/// The pool list's range proofs (ZPX-0005) of the legs `(v_j, γ_j)`, in order, on the link's transcript after `e`. A value out
/// of its range is refused.
pub fn prove_ranges(
    state: [u8; 32],
    block: &Block,
    v: &[[u8; 32]],
    gamma: &[[u8; 32]],
    nonces: &mut Nonces,
) -> Result<Vec<u8>, ZError> {
    prove(state, block, v, gamma, nonces, None, false)
}

fn prove(
    state: [u8; 32],
    block: &Block,
    v: &[[u8; 32]],
    gamma: &[[u8; 32]],
    nonces: &mut Nonces,
    skip: Option<Check>,
    low_bits: bool,
) -> Result<Vec<u8>, ZError> {
    let ranges = block.pool_ranges_but(skip)?;
    let read = |b: &[[u8; 32]]| -> Result<Zeroizing<Vec<Fr<C>>>, ZError> {
        let mut o = Zeroizing::new(Vec::with_capacity(b.len()));
        for x in b {
            o.push(decode_scalar::<C>(x)?);
        }
        Ok(o)
    };
    let (v, gamma, zero) = (read(v)?, read(gamma)?, Fr::<C>::from(0u64));
    let legs = 2 + usize::from(block.fee_leg());
    if v.len() != legs || gamma.len() != legs {
        return Err(ZError::BadStatement(
            "tax: one value and one blinding a leg",
        ));
    }
    let mut tr = Transcript::from_state(state);
    let mut out = Vec::new();
    for r in ranges.iter() {
        let x = Zeroizing::new(r.value_fr::<C>(&v, &zero));
        let g = Zeroizing::new(r.combine::<C>(&gamma, &zero));
        let p = if low_bits {
            bp::prove_low_bits(&mut tr, gens(), r.width, &x, &g, nonces)?
        } else {
            bp::prove(&mut tr, gens(), r.width, &x, &g, nonces)?
        };
        out.extend(p.encode());
    }
    Ok(out)
}

/// The link's equations as terms on slots, with what the range proofs beside them need: [`SLOT_G`], [`SLOT_HB`], then
/// `points` from [`SLOT_POINTS`].
pub struct LinkFold<'a> {
    /// The link's transcript after `e`.
    pub state: [u8; 32],
    /// The link's responses in ZPX-0005's sequence.
    pub responses: &'a [u8],
    pub block: &'a Block,
    /// The range proofs, in the list's order.
    pub proofs: &'a [u8],
    pub points: &'a [[u8; 128]],
    /// Each equation as terms that sum to `O`, in ZPX-0005's order.
    pub equations: &'a [Vec<(usize, [u8; 32])>],
    /// The slots of `V_0`, `V_1`, `[V_2]`.
    pub legs: &'a [usize],
}

/// The merged check: the word ranges first, then the link's equations and every range equation in one MSM, the weights the
/// powers of a challenge of a fork that absorbs the responses and every range proof (CTR-ZTH-0053's `fold.proof`).
pub fn verify_link(l: &LinkFold) -> Result<(), ZError> {
    verify_but(l, None).map(|_| ())
}

fn verify_but(l: &LinkFold, skip: Option<Check>) -> Result<[u8; 32], ZError> {
    let ranges = l.block.pool_ranges_but(skip)?;
    let mut rest = l.proofs;
    let mut proofs = Vec::with_capacity(ranges.len());
    for r in ranges.iter() {
        let (p, tail) = rest
            .split_at_checked(RangeProof::<C>::wire_len(r.width))
            .ok_or(ZError::BadProof("range proofs length"))?;
        proofs.push(RangeProof::<C>::decode(r.width, p)?);
        rest = tail;
    }
    if !rest.is_empty() {
        return Err(ZError::BadProof("range proofs length"));
    }

    let mut tr = Transcript::from_state(l.state);
    let mut fork = tr.clone();
    fork.absorb("fold.proof", &[l.responses, l.proofs].concat());
    let rho = nz_challenge::<C>(&mut fork, "fold.rho")?;

    let mut f = Fold::<C>::new(gens(), &ranges, rho)?;
    let mut slots = vec![f.g, f.hb];
    for p in l.points {
        slots.push(f.slot(decode_point::<C>(p)?));
    }
    let slot = |i: &usize| {
        slots
            .get(*i)
            .copied()
            .ok_or(ZError::BadStatement("tax: no such slot"))
    };
    let legs = l.legs.iter().map(slot).collect::<Result<Vec<_>, _>>()?;
    if legs.len() != 2 + usize::from(l.block.fee_leg()) {
        return Err(ZError::BadStatement("tax: one commitment a leg"));
    }
    for e in l.equations {
        let terms = e
            .iter()
            .map(|(i, s)| Ok((slot(i)?, decode_scalar::<C>(s)?)));
        f.equation(terms.collect::<Result<Vec<_>, ZError>>()?);
    }
    f.ranges(&mut tr, &ranges, &proofs, &legs, None, skip)?;
    f.holds()?;
    Ok(encode_scalar::<C>(&rho))
}

/// Test-only (feature `test-hooks`): the prover without its range checks, the verifier with one check left out and the fold's
/// weight.
#[cfg(feature = "test-hooks")]
pub mod hooks {
    use super::*;

    /// [`prove_ranges`] over the low bits of each value; `words` a word check of the block left out.
    pub fn prove_low_bits(
        state: [u8; 32],
        block: &Block,
        v: &[[u8; 32]],
        gamma: &[[u8; 32]],
        nonces: &mut Nonces,
        words: Option<Check>,
    ) -> Result<Vec<u8>, ZError> {
        prove(state, block, v, gamma, nonces, words, true)
    }

    pub fn verify_link_without(l: &LinkFold, check: Option<Check>) -> Result<(), ZError> {
        verify_but(l, check).map(|_| ())
    }

    /// `ρ` of a valid check.
    pub fn fold_rho(l: &LinkFold) -> Result<[u8; 32], ZError> {
        verify_but(l, None)
    }
}
