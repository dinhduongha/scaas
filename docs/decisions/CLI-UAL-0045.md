### CLI-UAL-0045 — Bitcoin: `ua-rs` signs the sighash it is given and computes none
- old: — · status: current · owner: no · date: 2026-11-17 · normative: clients/ua-libraries.md#CLI-UAL-0045 · superseded-by: —

**Why.** Computing the BIP-143 / BIP-341 sighash needs a Bitcoin transaction model, which is an encoder, and encoding stays with the app's backends (CLI-UAL-0001 Scope, owner 2026-11-17); the cross-check still compares signed bytes because the app compares the sighashes of its encoders and ECDSA here is deterministic. The change chain and `witness_program` let the app reach an imported wallet's change funds and build scripts (and regtest addresses) without decoding an address. Controller call (CLI-UAL-0063).
**Cost if wrong.** A raw 32-byte sighash hides its preimage: the caller's guard (CLI-SGN-0054) carries that risk; a backend that grinds low R gives other bytes (cross-verify instead).
**Status.** BUILT: T7 `cebe014f1` (BIP-143, BIP-340, BIP-341 key-path rows byte-equal). UNAUDITED.
**Source.** [native spec](../superpowers/specs/2026-11-17-ua-rs-native.md) §5; Fable review `20261117-11-fable-fable-high-spec.md` (F1–F24, kept outside the repository; spec §18) F6, F7, F12, F19.
