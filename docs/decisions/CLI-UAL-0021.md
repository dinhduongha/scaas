### CLI-UAL-0021 — A decrypting command takes a location and raw words; the facade parses and rebuilds (library duty 2)
- old: — · status: current · owner: yes · date: 2026-11-06 · normative: clients/ua-libraries.md#CLI-UAL-0021 · superseded-by: —

**Why.** One parser in the facade beats one in every reading layer; explicit parameters still hold (every word in a named field; only code, memos and proofs are `bytes`).
**Cost if wrong.** A contract layout change moves the pin file (T19c on `ua-mtx-merge`) and the forge state rows.
**Status.** BUILT: T15e `e7d6349d` (PQZ), T14b `3b813d16` (Zether), forge rows `f9910a31`, `fe92dbf2` on `ua-mtx-merge`, C ABI and bindings T15g `8190e4c7`. Request shapes: CLI-UAL-0055.
**Source.** [no-oracle spec](../superpowers/specs/2026-11-06-no-decryption-oracle.md) §4.3, §4.4, §4.7.
