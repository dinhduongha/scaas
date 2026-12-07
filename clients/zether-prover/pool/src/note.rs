// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-0028, ZAP-0033, ZAP-0064: the note `(v, label, a, ρ)`, its owner, leaf and nullifiers, `ρ′` and the hidden-amount
//! memo `wMemo`. Every value is a field word `< r` (`Fr`); amounts are `u64`. UNAUDITED.

use crate::poseidon::{hash2, tag};
use ark_bls12_381::Fr;
use ark_ff::{PrimeField, Zero};

/// ZAP-0028's key chain: the spend authority `ak = hash2(AK, ask, 0)`.
pub fn ak(ask: Fr) -> Fr {
    hash2(tag::AK, ask, Fr::zero())
}

/// The incoming key `o = hash2(IVK, ak, nk)`.
pub fn ivk(ak: Fr, nk: Fr) -> Fr {
    hash2(tag::IVK, ak, nk)
}

/// The address `a = hash2(OWNER, o, d)` of the incoming key `o` under the diversifier `d`.
pub fn owner(o: Fr, d: Fr) -> Fr {
    hash2(tag::OWNER, o, d)
}

/// The right pair `p = hash2(T, a, ρ)`, `T = PASSED` for a passed-on note (ZAP-0033), else `PAIR`.
pub fn pair_right(passed: bool, a: Fr, rho: Fr) -> Fr {
    hash2(if passed { tag::PASSED } else { tag::PAIR }, a, rho)
}

/// `cm = hash2(LEAF, hash2(PAIR, v, label), p)`.
pub fn leaf(v: u64, label: Fr, p: Fr) -> Fr {
    hash2(tag::LEAF, hash2(tag::PAIR, Fr::from(v), label), p)
}

/// `index + 2^32·poolId` (`poolId < 2^222`, ZAP-0006, so the word stays `< r`).
fn position(index: u32, pool_id: Fr) -> Fr {
    Fr::from(index) + pool_id * Fr::from(1u64 << 32)
}

/// `LINEAGE`: `nf = hash2(NF, nk, index + 2^32·poolId)`.
pub fn nf_lineage(nk: Fr, index: u32, pool_id: Fr) -> Fr {
    hash2(tag::NF, nk, position(index, pool_id))
}

/// `CREATOR`: `nf = hash2(NF, ρ, index + 2^32·poolId)`.
pub fn nf_creator(rho: Fr, index: u32, pool_id: Fr) -> Fr {
    hash2(tag::NF, rho, position(index, pool_id))
}

/// `ρ′ = hash2(RHO, ρ, 0)`, the change secret of a passed-on note (ZAP-0033).
pub fn rho_next(rho: Fr) -> Fr {
    hash2(tag::RHO, rho, Fr::zero())
}

/// The association leaf of a label, `hash2(ASSOC, label, 0)` (ZAP-0030).
pub fn assoc_leaf(label: Fr) -> Fr {
    hash2(tag::ASSOC, label, Fr::zero())
}

/// `wMemo = w + hash2(WMEMO, nsec, changeLeaf)`: the mask keyed to the attempt (`changeLeaf`), not the note (R-1).
pub fn wmemo(w: u64, nsec: Fr, change_leaf: Fr) -> Fr {
    Fr::from(w) + hash2(tag::WMEMO, nsec, change_leaf)
}

/// `w` from `wMemo` with the nullifier's secret and the change leaf; `None` unless the result is `< 2^64`.
pub fn wmemo_recover(wmemo: Fr, nsec: Fr, change_leaf: Fr) -> Option<u64> {
    let b = (wmemo - hash2(tag::WMEMO, nsec, change_leaf))
        .into_bigint()
        .0;
    b[1..].iter().all(|l| *l == 0).then_some(b[0])
}
