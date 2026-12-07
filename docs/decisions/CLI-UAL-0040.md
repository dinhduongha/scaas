### CLI-UAL-0040 — Reference reading layers: `zether-read-balance --rpc` and `pqz-read`
- old: — · status: current · owner: yes · date: 2026-11-07 · normative: clients/ua-libraries.md#CLI-UAL-0040 · superseded-by: —

**Why.** Owner 2026-11-07 approved `pqz-read` (T15m) after Fable's verdict that PQZ had no reference layer. Controller: a `[[bin]]` of the `ua-rs` package with required feature `pqz`, so it uses the facade's own `STATE_LAYOUT` and no crate is added; the library is unchanged; the key arrives on stdin, the URL and body go to `curl` on its stdin; `--registry` and `--ua` are the holder's configuration.
**Cost if wrong.** Stated residuals: `_info` offsets and the registry's `pqzKey` slot hand-copied, `--registry` unchecked against the token's immutable, no `codeHash` check, disclosure, memo and debit commands not wired.
**Status.** BUILT: `zether-read-balance` T14b `3b813d16`, `pqz-read` T15m `6c6e81d0`, against a local `anvil`. UNAUDITED.
**Source.** [plan](../superpowers/plans/2026-11-05-ua-rs-sign.md) T14b, T15m; [no-oracle spec](../superpowers/specs/2026-11-06-no-decryption-oracle.md) §4.12.
