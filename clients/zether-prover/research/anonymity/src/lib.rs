// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether anonymity research spike: Poseidon over BLS12-381 `Fr`, the depth-32 pool tree and the withdraw circuit
//! (grade Z-c) in Jellyfish's TurboPlonk with KZG. Research only. UNAUDITED.

pub mod circuit;
pub mod forged;
pub mod poseidon;
mod poseidon_consts;
pub mod soliditygen;
pub mod spike;
pub mod transcript;
pub mod tree;
