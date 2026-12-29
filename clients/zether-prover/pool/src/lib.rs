// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The Zether pool prover, L0 (docs/superpowers/specs/2026-11-30-zether-anonymity-core.md). UNAUDITED.
//!
//! **Secrets in memory** (reviews Z-4, CX3 C-1, CX4 C-1, R4-2; as `zether-prover`'s early audit CZT-3). Best effort
//! (the core spec's ZAP-0068 stated limit): only the named secret buffers this crate holds are wiped. Wiped: the
//! witnesses (`WithdrawWit`, `RagequitWit`, `DepositWit`: not `Copy`, zeroized on drop, Debug redacted); a proved
//! circuit's assignment and its committed values (`plonk::wipe`, called by the consuming entries; a caller of
//! `plonk::prove` calls it on its own circuit); the commit-and-prove column storage (its coefficients hold the value
//! and `r_0`, `r_1`; wiped on drop, errors included), the one accumulator the quotient's public-input sum and each
//! opening batch are summed in, and the CP blinders (the call's vector, the openings); the Poseidon gadget's round
//! scratch; every per-call seed (drawn into storage wiped on drop, wiped once seeded); the contribution's powers of `s`
//! and its copy of `s` (`setup::contribute`), the setup tool's seed and secret. No nonce log in a product build
//! (`sigma::Trace` keeps draws under `test-hooks` only). Not wiped: temporaries produced inside polynomial arithmetic in
//! this crate's prover (`plonk/prover.rs`: wire, permutation, quotient and linearisation polynomials, sums, FFT
//! buffers) and in dependencies (arkworks' and jellyfish's polynomials, MSM and FFT scratch, library-internal clones),
//! the ChaCha20 generators' state (rand_chacha 0.3 has no wipe), stack copies the compiler makes (nonces, blinders,
//! `s`, `t`, the amounts), and whatever a caller keeps.
//! Arithmetic on secrets is variable-time (the core spec's ZAP-0068 stated limit).

#[cfg(feature = "test-hooks")]
pub mod bench;
pub mod circuit;
#[cfg(feature = "test-hooks")]
pub mod forged;
#[cfg(feature = "test-hooks")]
pub mod kat;
pub mod keys;
pub mod note;
pub mod plonk;
pub mod poseidon;
mod poseidon_consts;
pub mod setup;
pub mod sigma;
pub mod strict;
pub mod tax_bytes;
pub mod tax_ctx;
#[cfg(feature = "test-hooks")]
pub mod tax_kat;
pub mod tax_range;
pub mod tax_sigma;
pub mod tree;

/// The crate version, as built.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(target_arch = "wasm32")]
mod wasm {
    use wasm_bindgen::prelude::wasm_bindgen;

    /// Test only (`test-hooks`; review Z-26): circuit 17's key digest and seeded proof made and verified on wasm32,
    /// `[digest, proof]` as hex, for the smoke to compare with `keys.json` and `proofs.json` (`kat::ragequit17`).
    #[cfg(feature = "test-hooks")]
    #[wasm_bindgen(js_name = ragequit17)]
    pub fn ragequit17_js() -> Result<Vec<String>, String> {
        let (d, p) = crate::kat::ragequit17()?;
        Ok(vec![hex::encode(d), hex::encode(p)])
    }

    /// Test only (`test-hooks`): `tax_pool_transcript.json`'s rows made and verified on wasm32 (`tax_kat::transcripts`), as JSON:
    /// the taxed credit's link, its range proofs and the merged check of both curve crates.
    #[cfg(feature = "test-hooks")]
    #[wasm_bindgen(js_name = taxPoolTranscripts)]
    pub fn tax_pool_transcripts_js() -> Result<String, String> {
        Ok(crate::tax_kat::transcripts()?.to_string())
    }

    /// Test only (`test-hooks`): `aud2_tax_transcript.json`'s rows on wasm32, as [`tax_pool_transcripts_js`] (SAU-0014).
    #[cfg(feature = "test-hooks")]
    #[wasm_bindgen(js_name = secondTaxPoolTranscripts)]
    pub fn second_tax_pool_transcripts_js() -> Result<String, String> {
        Ok(crate::tax_kat::second_transcripts()?.to_string())
    }

    /// Test only (`test-hooks`): the prove-cost harness's case on wasm32 (`smoke/bench.cjs`; ZAP-0034): one circuit's
    /// keys, a proof by the product entry from fresh randomness, and the last proof verified here with its bytes
    /// `[public, cCp, proof]` as hex, for the native check (`zether-pool-bench --check`).
    #[cfg(feature = "test-hooks")]
    #[wasm_bindgen]
    pub struct BenchCase(crate::bench::Case);

    #[cfg(feature = "test-hooks")]
    #[wasm_bindgen]
    impl BenchCase {
        #[wasm_bindgen(constructor)]
        pub fn new(id: u8) -> Result<BenchCase, String> {
            crate::bench::Case::new(id).map(BenchCase)
        }

        pub fn gates(&self) -> u32 {
            self.0.gates() as u32
        }

        pub fn domain(&self) -> u32 {
            self.0.domain() as u32
        }

        pub fn prove(&mut self) -> Result<(), String> {
            self.0.prove()
        }

        pub fn verify(&self) -> Result<Vec<String>, String> {
            let m = self.0.verify()?;
            Ok(vec![
                hex::encode(m.public),
                hex::encode(m.ccp),
                hex::encode(m.proof),
            ])
        }
    }

    /// Test only (`test-hooks`): the linear memory's size in bytes, its peak (wasm memory never shrinks).
    #[cfg(feature = "test-hooks")]
    #[wasm_bindgen(js_name = wasmMemoryBytes)]
    pub fn wasm_memory_bytes() -> f64 {
        (core::arch::wasm32::memory_size(0) * 65_536) as f64
    }

    /// `version()` for the Node smoke (wasm-smoke.sh).
    #[wasm_bindgen(js_name = version)]
    pub fn version_js() -> String {
        super::version().into()
    }

    /// ZAP-0035's transcript header (the wasm32 header KAT: `u64` widths on a 32-bit target).
    #[wasm_bindgen(js_name = plonkHeader)]
    pub fn plonk_header_js(field_bits: u32, domain: u64, inputs: u64) -> String {
        hex::encode(crate::plonk::transcript::header(field_bits, domain, inputs))
    }

    /// ZAP-0070's Σ / PoK transcripts on wasm32: the state after the four header absorbs per init string (`SIGMA`,
    /// `AUDIT`, `CREDIT`, `OPENING`; tests/sigma.rs `st_after_every_absorb`), over hex words.
    #[wasm_bindgen(js_name = sigmaHeaderStates)]
    pub fn sigma_header_states_js(
        chain_uid: &str,
        chain_id: u64,
        token: &str,
        stmt: &str,
    ) -> Result<Vec<String>, String> {
        fn arr<const N: usize>(h: &str) -> Result<[u8; N], String> {
            hex::decode(h)
                .ok()
                .and_then(|v| v.try_into().ok())
                .ok_or_else(|| format!("{N}-byte hex"))
        }
        let d = crate::sigma::Domain {
            chain_uid: arr(chain_uid)?,
            chain_id,
            token: arr(token)?,
        };
        Ok(crate::sigma::header_states(&d, &arr(stmt)?)
            .iter()
            .map(hex::encode)
            .collect())
    }

    /// `hash2(tag, x, y)` over 32-byte big-endian hex words (the wasm32 Poseidon KAT); a word `>= r` is refused.
    #[wasm_bindgen(js_name = poseidonHash2)]
    pub fn hash2_js(tag: u32, x: &str, y: &str) -> Result<String, String> {
        use ark_ff::{BigInteger, PrimeField};
        let word = |h: &str| -> Result<_, String> {
            let b: [u8; 32] = hex::decode(h)
                .ok()
                .and_then(|v| v.try_into().ok())
                .ok_or("32-byte hex")?;
            crate::poseidon::fr_from_be32(&b).ok_or_else(|| "word >= r".to_string())
        };
        let h = crate::poseidon::hash2(tag.into(), word(x)?, word(y)?);
        Ok(hex::encode(h.into_bigint().to_bytes_be()))
    }
}
