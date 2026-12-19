// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `poolVerifyRagequit` (ZAP-0074; ZAP-0073's strict entry, ZAP-0036): any handle or none, no secret read. A ragequit's
//! public words (rebuilt by the caller from the typed operation and the stored leaf, 32 bytes each in the circuit's
//! order) and its proof bytes, answered accept or one refusal by the pool crate's strict entry of a product build: the
//! key bound to the `circuitId`, the length, every scalar `< r`, every point's encoding, curve, subgroup and identity,
//! then the reference verifier. That entry has no switch turning the canonical checks off and exists without
//! `test-hooks`. Circuits 16 and 17 only, refused before any key is built otherwise. Its caller, ZAP-0077's `…_sign`, is
//! the SDK's. UNAUDITED.
use super::keys::PoolKeys;
use crate::wallet::{Error, Result};
use zether_pool::plonk::ProvingKey;
use zether_pool::strict::{verify_strict, VerifyError};

/// Accept, or `PoolCircuit` (not 16 or 17), `PoolKeyMismatch`, `PoolProof` (a byte check or the reference verifier).
pub fn pool_verify_ragequit(
    keys: &PoolKeys,
    circuit_id: u8,
    public: &[u8],
    proof: &[u8],
) -> Result<()> {
    if !matches!(circuit_id, 16 | 17) {
        return Err(Error::PoolCircuit);
    }
    verify_under(keys.key(circuit_id)?, circuit_id, public, proof)
}

/// The strict entry under an explicit key (a key of another `circuitId` is `PoolKeyMismatch`).
fn verify_under(key: &ProvingKey, circuit_id: u8, public: &[u8], proof: &[u8]) -> Result<()> {
    verify_strict(key.vk(), circuit_id, public, proof).map_err(|e| match e {
        VerifyError::UnsupportedCircuit => Error::PoolCircuit,
        VerifyError::KeyMismatch => Error::PoolKeyMismatch,
        VerifyError::BadProof(_) => Error::PoolProof,
    })
}

#[cfg(all(test, feature = "vectors"))]
mod tests {
    use super::*;

    /// The key of one ragequit given for the other: `PoolKeyMismatch` before any byte check; its own key accepts.
    #[test]
    fn key_of_another_circuit_refused() {
        let rows: serde_json::Value = serde_json::from_slice(
            &std::fs::read(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../smartcontracts/vectors/zether-pool/proofs.json"
            ))
            .unwrap(),
        )
        .unwrap();
        let keys = PoolKeys::vectors_test_string();
        let w = |v: &serde_json::Value| hex::decode(&v.as_str().unwrap()[2..]).unwrap();
        for (c, other) in [(16u8, 17u8), (17, 16)] {
            let r = &rows["rows"][c as usize];
            let public: Vec<u8> = r["public"].as_array().unwrap().iter().flat_map(w).collect();
            let proof = w(&r["proof"]);
            assert_eq!(
                verify_under(keys.key(c).unwrap(), c, &public, &proof),
                Ok(())
            );
            assert_eq!(
                verify_under(keys.key(other).unwrap(), c, &public, &proof),
                Err(Error::PoolKeyMismatch),
                "key {other} as circuit {c}"
            );
        }
    }
}
