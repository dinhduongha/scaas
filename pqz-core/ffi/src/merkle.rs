// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Op 13 `OP_POOL_MERKLE_HASH` (PQP-0054; the Merkle hash plan, Task 2): the hashes of one update of a depth-32 pool tree,
//! natively, with the token's compression `C` (PQP-0011; `pqzh`'s optimised [`compress_opt`], equal to the reference on
//! every vector). A pure function of its input: it reads and writes no state and takes no pool id; the contract
//! supplies every node and stores every result (the contract layer's PQP-0007).
//!
//! Header, 32 bytes: `u8(13) ‖ u8(hashMatrix) ‖ u8(mode) ‖ 25 zero bytes ‖ be4(index)`; a digest is 8 `be8` words.
//! `APPEND` (mode 0): the leaf, then the frontier node of each set bit of `index`, ascending (`96 + 64·popcount(index)`
//! bytes); 32 compressions; the new root, then `cur` before the step at the lowest zero bit of `index` (128 bytes, 64
//! at `index = 2^32 − 1`). `PATH` (mode 1): the leaf and its 32 siblings, level 0 first (2,144 bytes); 32
//! compressions; the 32 values of `cur`, levels 1 to 32, the root last (2,048 bytes). Refusals, before any hashing: a
//! length other than the mode's, a non-zero pad byte, `hashMatrix > 1`, `mode > 1`, a word `>= q` in any digest. At a
//! set without a pool every input is refused (controller call 6). UNAUDITED.

/// `mode` 0
pub const APPEND: u8 = 0;
/// `mode` 1
pub const PATH: u8 = 1;
/// the header's length
pub const HEADER: usize = 32;

/// The op's answer to `input` (byte 0 is 13): `Some(result)` (64 or 128 bytes for `APPEND`, 2,048 for `PATH`) or
/// `None`, a refusal (the precompile answers its 32-byte zero word).
#[cfg(feature = "pqzh")]
pub fn hash(input: &[u8]) -> Option<Vec<u8>> {
    use pqzh_ligero::fq::{Fq, Q};
    use pqzh_ligero::pool::{compress_opt, empty_subtrees, PoolMatrix, D8, DEPTH};

    let h = input.get(..HEADER)?;
    if h[0] != pqz_stmt::pool::OP_POOL_MERKLE_HASH || h[3..28].iter().any(|&b| b != 0) {
        return None;
    }
    let m = match h[1] {
        0 => PoolMatrix::Mds,
        1 => PoolMatrix::P2,
        _ => return None,
    };
    let mode = h[2];
    let idx = u32::from_be_bytes([h[28], h[29], h[30], h[31]]);
    let nodes = match mode {
        APPEND => idx.count_ones() as usize,
        PATH => DEPTH,
        _ => return None,
    };
    if input.len() != HEADER + 64 + 64 * nodes {
        return None;
    }
    // every digest word canonical before any hashing
    let words = input[HEADER..]
        .as_chunks::<8>()
        .0
        .iter()
        .map(|c| u64::from_be_bytes(*c))
        .map(|w| (w < Q).then_some(Fq(w)))
        .collect::<Option<Vec<Fq>>>()?;
    let digest = |k: usize| -> D8 { std::array::from_fn(|i| words[8 * k + i]) };
    let put = |out: &mut Vec<u8>, d: &D8| d.iter().for_each(|w| out.extend(w.0.to_be_bytes()));
    let mut cur = digest(0);
    if mode == APPEND {
        let z = empty_subtrees(m);
        let (mut next, mut node) = (1, None);
        for (i, zi) in z.iter().take(DEPTH).enumerate() {
            if (idx >> i) & 1 == 1 {
                cur = compress_opt(m, &digest(next), &cur);
                next += 1;
            } else {
                node.get_or_insert(cur);
                cur = compress_opt(m, &cur, zi);
            }
        }
        let mut out = Vec::with_capacity(128);
        put(&mut out, &cur);
        if let Some(n) = node {
            put(&mut out, &n);
        }
        Some(out)
    } else {
        let mut out = Vec::with_capacity(64 * DEPTH);
        for i in 0..DEPTH {
            let s = digest(1 + i);
            cur = if (idx >> i) & 1 == 1 {
                compress_opt(m, &s, &cur)
            } else {
                compress_opt(m, &cur, &s)
            };
            put(&mut out, &cur);
        }
        Some(out)
    }
}

/// At a set without a pool (no `pqzh`): every op 13 input is refused (controller call 6).
#[cfg(not(feature = "pqzh"))]
pub fn hash(_input: &[u8]) -> Option<Vec<u8>> {
    None
}
