### CLI-UAL-0004 — Errors carry no input; no panic crosses the ABI
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: clients/ua-libraries.md#CLI-UAL-0004 · superseded-by: —

**Why.** An error string is the easiest leak of a word or a passphrase (F-47); `catch_unwind` does not help under `panic = "abort"` or on wasm32 (F-30).
**Cost if wrong.** frost-core has two OS-RNG panics; no FROST call is exported.
**Status.** BUILT: T12 `b62cb2b4`; `test_error_strings_never_contain_an_input`, `mnemonic_refusals_name_no_input`.
**Source.** [signer spec](../superpowers/specs/2026-11-05-ua-rs-sign.md) §9.2.
