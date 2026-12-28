// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool's sink key (PQP-0005): a public key derived from the chain and the set, its secret known to nobody. In every
//! build: a verifier service compares a hidden deposit's sink key with it (VS-0018 step 7). UNAUDITED.

use super::hash::expand;
use crate::ring::{centre, polys, Poly, N};

/// the sink key's public seed (PQP-0005): keccak256(abi.encode("SCAAS-PQZ-POOL-SINK-V1", chainUid, keccak256(set name)))
pub fn sink_seed(chain_uid: &[u8; 32]) -> [u8; 32] {
    let s = b"SCAAS-PQZ-POOL-SINK-V1";
    let mut head = [0u8; 32];
    head[31] = 0x60;
    let mut len = [0u8; 32];
    len[24..].copy_from_slice(&(s.len() as u64).to_be_bytes());
    let mut data = [0u8; 32];
    data[..s.len()].copy_from_slice(s);
    let set = crate::merkle::keccak(&[crate::set::NAME.as_bytes()]);
    crate::merkle::keccak(&[&head, chain_uid, &set, &len, &data])
}

/// `pk_pool` of `chain_uid` (PQP-0005): `expand(sink_seed, N)`, the coefficients centred
pub fn sink_key(chain_uid: &[u8; 32]) -> Vec<Poly> {
    let c: Vec<i64> = expand(&sink_seed(chain_uid), N)
        .iter()
        .map(|f| centre(f.0))
        .collect();
    polys(&c)
}

#[cfg(test)]
mod tests {
    use crate::fq::Q;

    /// the byte form (`pqz_ffi::pool::sink_key`) reduces a coefficient again, so only this sees one left in `[0, q)`
    #[test]
    fn sink_key_coefficients_are_centred() {
        let half = ((Q - 1) / 2) as i64;
        let c: Vec<i64> = super::sink_key(&[7; 32]).concat();
        assert_eq!(c.len(), super::N);
        assert!(c.iter().all(|x| x.abs() <= half));
        assert!(
            c.iter().any(|x| *x < 0),
            "the control: a centred key has negative coefficients"
        );
    }
}
