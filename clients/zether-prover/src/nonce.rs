//! Hedged prover nonces (docs/contracts/zether.md), two hashes: `seed = SHA-512("ZETHER-NONCE-v1" ‖ be8(|secrets|) ‖ secrets ‖ rng32)`,
//! then `k_i = SHA-512(seed ‖ be8(i)) mod r`, `i` from 1.
//! A broken RNG degrades to deterministic-per-(secret, statement) nonces instead of reuse
//! across statements, which is what leaks `x` (`x = (s1 - s2)/(c1 - c2)`).

use ark_ff::PrimeField;
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha512};
use zeroize::Zeroize;

use crate::curve::{Fr, ZCurve};
use crate::ZError;

pub struct Nonces {
    seed: [u8; 64],
    ctr: u64,
    /// Every draw's 64 bytes before the reduction, for a test that no draw is made twice. Never in a product build.
    #[cfg(feature = "test-hooks")]
    pub log: Vec<[u8; 64]>,
}

impl Nonces {
    /// `secrets` = the witness bytes plus anything statement-specific (e.g. transcript state). `ZError::Rng` if the RNG
    /// fails (early audit CZT-5: a named error, never a panic).
    pub fn new<R: RngCore + CryptoRng>(secrets: &[u8], rng: &mut R) -> Result<Self, ZError> {
        let mut r = [0u8; 32];
        rng.try_fill_bytes(&mut r).map_err(|_| ZError::Rng)?;
        let mut h = Sha512::new();
        h.update(b"ZETHER-NONCE-v1");
        h.update((secrets.len() as u64).to_be_bytes());
        h.update(secrets);
        h.update(r);
        r.zeroize();
        Ok(Self {
            seed: h.finalize().into(),
            ctr: 0,
            #[cfg(feature = "test-hooks")]
            log: Vec::new(),
        })
    }

    #[allow(clippy::should_implement_trait)] // generic over the curve per call: not an Iterator
    pub fn next<C: ZCurve>(&mut self) -> Fr<C> {
        self.ctr += 1;
        let mut h = Sha512::new();
        h.update(self.seed);
        h.update(self.ctr.to_be_bytes());
        let wide = h.finalize();
        #[cfg(feature = "test-hooks")]
        self.log.push(wide.into());
        Fr::<C>::from_be_bytes_mod_order(&wide)
    }
}

impl Drop for Nonces {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::curve::{encode_scalar, Bls12381};

    struct Fixed;

    impl RngCore for Fixed {
        fn next_u32(&mut self) -> u32 {
            0x5a5a_5a5a
        }
        fn next_u64(&mut self) -> u64 {
            0x5a5a_5a5a_5a5a_5a5a
        }
        fn fill_bytes(&mut self, b: &mut [u8]) {
            b.fill(0x5a);
        }
        fn try_fill_bytes(&mut self, b: &mut [u8]) -> Result<(), rand_core::Error> {
            b.fill(0x5a);
            Ok(())
        }
    }
    impl CryptoRng for Fixed {}

    /// The first two draws of a fixed input, computed by Python's hashlib from the header's two lines.
    #[test]
    fn nonce_first_draws() {
        let mut n = Nonces::new(b"secrets", &mut Fixed).unwrap();
        for want in [
            "6c50d4ea7fb43bd05b2046e938c8cd95ace8d4cb51274189e757962424152eaa",
            "4fe01f1da6eddc59662ddbbeba90c3ea0e16bda49b803d140fbd832eef513fd2",
        ] {
            let k = encode_scalar::<Bls12381>(&n.next::<Bls12381>());
            assert_eq!(hex::encode(k), want);
        }
    }
}
