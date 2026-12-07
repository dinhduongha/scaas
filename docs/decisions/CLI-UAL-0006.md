### CLI-UAL-0006 — A facade adds key custody and the ABI, and no request field can carry a key
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: clients/ua-libraries.md#CLI-UAL-0006 · superseded-by: —

**Why.** Ruling 4 of CLI-UAL-0050; an allow-list of fields per command, not a deny-list of secret names (F-35). Controller: the facade keeps only `seed32` for PQZ (32 bytes per key, not 6 KiB in the arena).
**Cost if wrong.** zether-prover's and pqz-core's own copies of a key on their stacks stay residuals of those crates.
**Status.** BUILT: T14 `2d8e1d11`, T15 `12b4577a`, fuzz targets `zether_cmd`, `pqz_cmd`.
**Source.** [signer spec](../superpowers/specs/2026-11-05-ua-rs-sign.md) §10; [plan](../superpowers/plans/2026-11-05-ua-rs-sign.md) T14, T15.
