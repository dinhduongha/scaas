<a id="ARCH-POS-0012"></a>
### ARCH-POS-0012 — One Rust toolchain for the repository
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: decisions/ARCH-POS-0012.md#ARCH-POS-0012 · superseded-by: —

**Rule.** Every Rust crate builds with one Rust toolchain, today 1.100.1, an exact patch, never a floating channel, named
once: the `rust-toolchain.toml` at the repository root (targets `wasm32-unknown-unknown` and `wasm32v1-none`); no crate has
its own toolchain file and no script names a toolchain. A local run overrides it with the standard `RUSTUP_TOOLCHAIN`; CI
sets one workflow variable `RUST_TOOLCHAIN` (default 1.100.1, a manual run may choose another), which every job installs
and exports as `RUSTUP_TOOLCHAIN`. Every package that declares a `rust-version` declares 1.100.1 (the minimum, equal to
the toolchain, not an exact pin). Docker Rust bases are pinned by digest. Solana's `cargo build-sbf` keeps the
platform-tools rustc it brings. A newer toolchain needs the NEAR check first: wasm features, sizes and sandbox gas against
the previous toolchain. The weekly ARCH-POS-0030 check warns on a newer patch. alloy's requirement is `~2.6` in every crate
that declares it (scaas-node, scaas-pqz-verifier, scaas-rpc, scaas-sdk, scaas-cli, pqchat-core, pqvault-core).
**Why.** The owner asked to raise the version, keep one, and make it one shared variable (2026-11-05), then to take the
newest stable on an exact patch (2026-11-29). cargo-near 0.23.0 (and 0.22.0) build through `cargo-near-build` 0.11.5,
which sets no rustc ceiling when near-sdk declares `[package.metadata.near] min_protocol_version` >= 84 (near-sdk 5.30.0
declares 88, 5.30.2 declares 85; the nearcore 2.12+ VM accepts bulk-memory and trunc-sat), and 1.86 otherwise; so the NEAR
check is a measured one, not a cap. 1.97.1 remains the floor of the Solana host tests (Agave 4.3 / 4.4 crates).
**Cost if wrong.** A crate that needs a newer compiler waits until NEAR's cap moves, or the repository moves together.
**Source.** Owner rulings 2026-11-05 (toolchain; alloy held at `~1.6`); owner 2026-11-29 (newest stable if NEAR allows;
an exact patch); the Change below.

Change (owner: yes, 2026-11-29; status: BUILT on branch `deps-rust-toolchain`, merged into `deps-bump` as 9847fa97a): the
toolchain moves 1.97.1 → 1.100.1 (the newest stable, 2026-11-25; 1.100.0 was 2026-11-12) everywhere: `rust-toolchain.toml`,
CI `RUST_TOOLCHAIN` in `ci.yml`, `pqz-gate.yml` and `deps-weekly.yml`, the 24 `rust-version` fields, the artifact image's
`RUST_VERSION`; cargo-near 0.22.0 → 0.23.0 (NET-NEAR-0012); rustfmt 1.9.0 → 1.11.0 with no format change in any crate; alloy
`~1.6` → `~2.6` (ARCH-POS-0030, the alloy lane). The NEAR evidence, old (1.97.1, cargo-near 0.22.0) against new (1.100.1,
cargo-near 0.23.0): the build prints that protocol version 88 accepts rustc 1.100.1; `smartcontracts/scripts/test.sh near`
is green on the new toolchain (the old one had one `gas_pins_hold` timing flake on a loaded host, green on a rerun); wasm
features identical (sign-extension and bulk-memory only; no reference-types, multi-value, simd, trunc-sat, tail-call,
exceptions, gc, multi-memory or memory64; wasm-tools 1.263 validate with each feature removed in turn); contract sizes
−1.5 % to +2.7 % (dex 157,221 → 157,381 B, relayexec 45,561 → 46,802, relayfee 115,351 → 113,679, token 567,538 → 570,445,
spike_p256 90,394 → 91,372, target_fixture 99,968 → 100,063, test_receiver 94,174 → 94,556); sandbox gas over 627 paired
figures −0.40 % to +0.13 % per test file (single calls −12.2 % to +3.3 %, every gas-pin test green). Solana (CI run
46234108223), Soroban and Cosmos pass on the new toolchain. Code changes beyond version lines are lint ports only
(`chunks_exact` → `as_chunks`, one duplicated attribute, two index loops); the pqz-core sources keep their form (no core
source change, no full gate). The Nethermind plugin's build image moves with it (ARCH-POS-0030, the controller Change of
2026-11-29). The ARCH-POS-0030 Change of 2026-11-28 item (1), "the Rust toolchain stays at 1.97.1", is superseded by this
Change. Evidence: the lane commits 2bf1ca642, cfe15e93f, 1d46005de and CI `ci-full` run 46253748374 (69 of 70 jobs;
the red Dart `gen --check` cell fixed by 1d46005de).
