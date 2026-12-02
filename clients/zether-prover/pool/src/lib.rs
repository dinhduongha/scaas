// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The Zether pool prover, L0 (docs/superpowers/specs/2026-11-30-zether-anonymity-core.md). UNAUDITED.

pub mod circuit;
pub mod note;
pub mod plonk;
pub mod poseidon;
mod poseidon_consts;
pub mod tree;

/// The crate version, as built.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(target_arch = "wasm32")]
mod wasm {
    use wasm_bindgen::prelude::wasm_bindgen;

    /// `version()` for the Node smoke (wasm-smoke.sh).
    #[wasm_bindgen(js_name = version)]
    pub fn version_js() -> String {
        super::version().into()
    }

    /// ZAP-35's transcript header (the wasm32 header KAT: `u64` widths on a 32-bit target).
    #[wasm_bindgen(js_name = plonkHeader)]
    pub fn plonk_header_js(field_bits: u32, domain: u64, inputs: u64) -> String {
        hex::encode(crate::plonk::transcript::header(field_bits, domain, inputs))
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
