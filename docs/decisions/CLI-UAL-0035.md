### CLI-UAL-0035 — Requirement 5: catalogued token
- old: — · status: current · owner: yes · date: 2026-11-06 · normative: clients/ua-libraries.md#CLI-UAL-0035 · superseded-by: —

**Why.** A fabricated token contract can hold any words.
**Status.** SPECIFIED; the reference layers check the factory index's `_rec[token]` (word 2: class TOKEN, the facade's kinds) at the slot and packing of its pin (T20b, CLI-UAL-0057).
**Source.** [no-oracle spec](../superpowers/specs/2026-11-06-no-decryption-oracle.md) §4.2.
