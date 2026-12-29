// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! CLI-TUI-0011: the release chain profiles' SHA-256, pinned in the binary beside the compiled-in text (`src/chain_profiles.rs` checks the
//! one against the other at start).
use sha2::{Digest, Sha256};

fn main() {
    println!("cargo:rerun-if-changed=chain-profiles/release.json");
    let text = match std::fs::read("chain-profiles/release.json") {
        Ok(t) => t,
        Err(e) => {
            println!("cargo:warning=chain-profiles/release.json unreadable: {e}");
            std::process::exit(1);
        }
    };
    let hex: String = Sha256::digest(&text)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    println!("cargo:rustc-env=SCAAS_TUI_RELEASE_SHA256={hex}");
}
