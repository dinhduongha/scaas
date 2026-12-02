// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The Zether pool prover, L0 (docs/superpowers/specs/2026-11-30-zether-anonymity-core.md). UNAUDITED.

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
}
