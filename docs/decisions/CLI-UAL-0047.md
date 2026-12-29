### CLI-UAL-0047 — Native vectors: `native.json` first by clientkeys, both ways, fixed randomness test-only
- old: — · status: current · owner: no · date: 2026-11-17 · normative: clients/ua-libraries.md#CLI-UAL-0047 · superseded-by: —

**Why.** The controller's reading of TODO 8c (6) (CLI-UAL-0063): vectors in `smartcontracts/vectors/` that every backend reads; clientkeys writes every row first (CLI-UAL-0001). A file of its own keeps the `ua/` files and their readers unchanged. Randomized schemes are checked both ways, as `rs_signatures.json`.
**Cost if wrong.** A bug shared by one library's signer and verifier would pass without the both-ways rows; if sr25519's fixed-randomness rows prove impossible (T0), no row pins its nonce derivation byte for byte.
**Status.** BUILT: T4 `7e752faa2`, T6a `290021791` (rows appended, the generator asserts the rest unchanged), T9 `5e4aa392c` (`rs_native.json`). UNAUDITED.
**Source.** [native spec](../superpowers/specs/2026-11-17-ua-rs-native.md) §12; Fable review `20261117-11-fable-fable-high-spec.md` (F1–F24, kept outside the repository; spec §18) F6, F8, F9, F24.
