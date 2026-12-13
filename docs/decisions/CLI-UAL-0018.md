### CLI-UAL-0018 — A `seed` vault holds the BIP-39 entropy at its own length
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: clients/ua-libraries.md#CLI-UAL-0018 · superseded-by: —

**Why.** A fixed 32-byte payload broke 12 to 21-word imports (Codex C-10). Vault v1 in Rust (Q3): one format in every client, a JS vault opens in Rust and the reverse; scrypt is memory-hard at 128 MiB; Argon2id only as a later vault version for every client at once.
**Cost if wrong.** scrypt at 128 MiB grows wasm32 linear memory past 160 MiB; unmeasured on a phone browser (CLI-UAL-0043).
**Status.** BUILT: clientkeys T1b `f770b6b6`, `ua-rs` T9 `6e092199`; `vault.json`, `rs_vault.json` both ways.
**Source.** [signer spec](../superpowers/specs/2026-11-05-ua-rs-sign.md) §8.1, §14 Q3; [Codex review](../research/ua-rs-sign-codex-review.md).
