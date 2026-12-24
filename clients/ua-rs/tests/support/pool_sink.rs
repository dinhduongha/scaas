// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool's sink and its key (PQP-0005), written from the rule and not from the library. UNAUDITED.
use pqz_ffi::pool::hash::{self as ph, PoolMatrix, PoolSet};
use pqz_ffi::stmt::PK_BYTES;
use scaas_ua::keccak256;
type Word = [u8; 32];

pub fn sink() -> Word {
    keccak256(b"scaas.pqz.pool.sink.v1")
}
/// `pk_pool` (PQP-0005), written here from the rule: `expand(keccak256(abi.encode(<tag>, chainUid, keccak256(set))))`.
pub fn pk_pool(set: PoolSet, uid: &Word) -> Vec<u8> {
    let q = ph::constants(set, PoolMatrix::Mds).q;
    let mut head = [0u8; 32];
    head[31] = 0x60;
    let mut len = [0u8; 32];
    len[31] = 22;
    let mut tag = [0u8; 32];
    tag[..22].copy_from_slice(b"SCAAS-PQZ-POOL-SINK-V1");
    let name = keccak256(set.name().as_bytes());
    let seed = keccak256(&[head, *uid, name, len, tag].concat());
    let mask = u64::MAX >> q.leading_zeros();
    let mut out = Vec::new();
    for ctr in 0u64.. {
        for w in keccak256(&[&seed[..], &ctr.to_be_bytes()].concat())
            .as_chunks::<8>()
            .0
        {
            let w = u64::from_be_bytes(*w) & mask;
            if w < q && out.len() < PK_BYTES {
                out.extend(w.to_be_bytes());
            }
        }
        if out.len() == PK_BYTES {
            break;
        }
    }
    out
}
