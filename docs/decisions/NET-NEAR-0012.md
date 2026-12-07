### NET-NEAR-0012 — NEAR: Rust on near-sdk, contracts built with opt-level 3
- old: — · status: current · owner: no · date: 2026-10-28 · normative: networks/near.md#NET-NEAR-0012 · superseded-by: —

**Rule.** NEAR contracts are Rust with `near-sdk` 5.30.0 (controller call, accepted by the owner), built by cargo-near
0.22.0 into `target/near/<crate>/<crate>.wasm`, with `opt-level = 3`, not `"z"` (controller call 2026-10-28 after
Task 1, owner may override). Status: BUILT (`a2a64668`).
**Why.** At `"z"` a P-256 verify costs 29.0 Tgas, at 3 it costs 20.005 (31 % less) for about 11 KB more wasm; every
later msig bound uses 20 Tgas per verify.
**Cost if wrong.** A larger wasm storage stake per deployed account (token 559,120 B today).
**Source.** near-algorand Task 1 report, concern 1; `smartcontracts/near/runs/2026-10-28-p256-spike.txt`.

Change (2026-11-29; status: BUILT on branch `deps-families`, merged into `deps-bump` as b9e3aabf1, then the toolchain of ARCH-POS-0012's Change of 2026-11-29): near-sdk and near-contract-standards 5.30.0 → 5.30.2, near-crypto and near-primitives 0.38.0 → 0.38.1, RustCrypto `p256` 0.13.2 → 0.14.0 (contracts and tests; the 0.14 port normalises `s`), cargo-near 0.22.0 → 0.23.0, Rust 1.100.1. Wasm: the near-sdk patch within ±63 B per contract; `p256` 0.14: token 567,601 → 577,775 B, spike_p256 90,394 → 100,416 B.

Change (open, for the owner, 2026-11-29): **a P-256 verify is about 8.2 Tgas cheaper on `p256` 0.14** (passkey `mtx_add_origin` median 22.385 → 14.175 Tgas; the 9-signature passkey `msig` settle leg 184.963 → 111.156; `relay_fee_mandate_open` max 280.787 → 174.014; ed25519 and secp256k1 operations about 0.011 Tgas dearer; the near-sdk patch moves every figure by less than 0.05 Tgas). The 20.005 Tgas per verify above, from the 2026-10-28 spike on 0.13.2, sizes `MSIG_MAX_MEMBERS` = 12 ([NET-NEAR-0004](../networks/near.md#NET-NEAR-0004)) and the router's 25 Tgas passkey `sig_gas` pin; with 0.14 a verify costs about 12 Tgas. Both stay as they are until the spike is re-run on the new build and the owner decides the cap and the pin (after the round; no gas calibration without the owner).

Change (owner: yes, 2026-11-29, closes the open Change above): **no re-run.** `MSIG_MAX_MEMBERS` stays 12 and the router's passkey `sig_gas` pin stays 25 Tgas, both sized by the 20.005 Tgas of the 0.13.2 spike; on `p256` 0.14 a verify costs about 12 Tgas, so both are now safe upper bounds, not tight ones. The figures measured on 0.13.2 stay in [networks/near.md](../networks/near.md#NET-NEAR-0012) with that note.
