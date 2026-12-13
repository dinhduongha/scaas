### CLI-UAL-0039 — Another family needs a trusted node and a layout parser
- old: — · status: current · owner: yes · date: 2026-11-06 · normative: clients/ua-libraries.md#CLI-UAL-0039 · superseded-by: —

**Why.** Owner decision Q2, recorded as moot for `ua-rs`: it has no chain adapters (T15f dropped), so nothing in it blocks Zether on Soroban, Algorand or Solana.
**Cost if wrong.** Each such family needs its own Zether layout parser before its words are accepted.
**Status.** SPECIFIED: EVM is the only parser built.
**Source.** [no-oracle spec](../superpowers/specs/2026-11-06-no-decryption-oracle.md) §7.
