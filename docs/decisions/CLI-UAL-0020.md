### CLI-UAL-0020 — No bare ciphertext in a production artifact (library duty 1)
- old: — · status: current · owner: yes · date: 2026-11-06 · normative: clients/ua-libraries.md#CLI-UAL-0020 · superseded-by: —

**Why.** ARCH-POS-0013; the raw commands were the oracle (no-oracle F1 to F3, F6 to F8).
**Cost if wrong.** Test code keeps the raw forms under `vectors`, so CLI-UAL-0025 must hold.
**Status.** BUILT: T15c `9ee9d76a`, `6978925b`, T15c2 `945e91d7`, `e32f03b7`, T15e `e7d6349d`, T14b `3b813d16`, T15l `8dc90183`. UNAUDITED.
**Source.** [no-oracle spec](../superpowers/specs/2026-11-06-no-decryption-oracle.md) §4.3, §4.5.
