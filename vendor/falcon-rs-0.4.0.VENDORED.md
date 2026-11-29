# falcon-rs 0.4.0, vendored

- Source: <https://static.crates.io/crates/falcon-rs/falcon-rs-0.4.0.crate> (crates.io package `falcon-rs` 0.4.0, released
  2026-11-17)
- Crate sha256: `7efd548cc428112069ef69eb36713d1e9a7bd577aa2b500742777bcb9d3a1d26`
- Upstream: <https://github.com/lattice-safe/falcon-rs>, commit `4ac07dd884818e3af568bcc7bc0012b9b4da6329` (its
  `.cargo_vcs_info.json`)
- License: MIT (`LICENSE`): Copyright (c) 2017-2019 Falcon Project (Thomas Pornin); Copyright (c) 2026 Rust port contributors
- Vendored: 2026-11-29 (owner 2026-11-28, ARCH-POS-30: falcon-rs 0.3.1 -> 0.4.0 with feature `round3`, on wasm32 and native,
  replacing the PQClean C). The package as published; `.cargo-ok` and `.cargo_vcs_info.json` dropped, and **one step**
  (`scripts/vendor.sh` `round3_path`): the line `path = "../falcon-rs-0.3.1"` added under `[dependencies.falcon-round3]` in
  `Cargo.toml`, so its `round3` dependency (crates.io `falcon-rs` `=0.3.1`) builds from
  [vendor/falcon-rs-0.3.1](falcon-rs-0.3.1.VENDORED.md), the audited tree, and not from the registry. Nothing else is edited.
- Installed, not committed ([ARCH-POS-24](../docs/decisions.md#ARCH-POS-24)): `scripts/vendor.sh install` writes
  `vendor/falcon-rs-0.4.0/` (crate sha256 checked first, then the step); `scripts/vendor.sh check` requires the git tree id
  `ce1881a943e0072ba67d67e697b23d5ee08daa40` (the tree after the step).
- Use: `ua-rs` feature `pq`, every target (`default-features = false, features = ["round3", "fpemu"]`): only
  `falcon::round3::falcon::*` and `falcon::round3::shake::InnerShake256Context` in `src/falcon/soft.rs` (CLI-UAL-66). The
  `round3` module is `pub use falcon_round3::*`, the published falcon-rs 0.3.1 unchanged, so the code that keys, signs and
  verifies is the 0.3.1 tree; 0.4.0's own code (its default FN-DSA per the draft FIPS 206, the key conversion of `round3`) is
  compiled but not called.
- Status: **UNAUDITED.** The Fable read of 2026-11-26 ([record](../docs/audit/audited/vendor-falcon-rs.md)) covers the
  falcon-rs 0.3.1 tree this package re-exports, not 0.4.0's own code or the native use; the owner ordered a new audit read
  (ARCH-POS-14) of this path.
