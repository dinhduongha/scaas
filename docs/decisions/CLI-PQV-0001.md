### CLI-PQV-0001 — `pqvault-core` signs and encrypts only through `ua-rs`; the SDK module is `pqvault`; the `scaas` build only
- old: — · status: current · owner: yes · date: 2026-11-17 · normative: clients/pqvault-core.md#CLI-PQV-0001 · superseded-by: —

**Rule.** Owner 2026-11-17, V11 and the stack as proposed: contract → `pqvault-core` (a separate Rust crate, like `pqchat-core`) → the `scaas-sdk` module `pqvault` → scaas-app's `scaas` build and scaas-tui; every signature, KEM, KDF and AEAD through `ua-rs` (CLI-UAL-0001).
**Why.** One signer and crypto core; `vault` in the SDK already names the seed vault.
**Cost if wrong.** A flaw in `ua-rs` reaches the vault too; clientkeys' vectors stay the independent writer.
**Source.** owner 2026-11-17 (V11); spec `superpowers/specs/2026-11-17-pqvault.md` §7, §8. Status: SPECIFIED.

Change (owner 2026-11-17, ruling N2, the dependency reversed, relayed by the coordinator; status: SPECIFIED): old, `pqvault-core` over `ua-rs` and `scaas-rpc`, reached by apps through the `scaas-sdk` module `pqvault` (V11); new, `pqvault-core` is an app core above `scaas-sdk`: it depends on the SDK, the SDK knows nothing about PqVault and has no `pqvault` module, every signature, KEM, KDF and AEAD still runs in `ua-rs` reached through the SDK (CLI-UAL-0001 holds), and scaas-app links it in its one Rust library `app-core-rust` with the feature `pqvault` (scaas-app's contract section 12). Why: the SDK is the generic platform any app core uses, a third party's as well as SCaaS's own. Cost: the SDK needs a generic app-core surface (key handles, app signing, reads, submission), which the SDK spec specifies; if its two conditions cannot be met, the code stays inside the SDK (CLI-PQV-0012).
