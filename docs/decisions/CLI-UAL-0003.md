### CLI-UAL-0003 — Every outside input is bounded by length and depth
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: clients/ua-libraries.md#CLI-UAL-0003 · superseded-by: —

**Why.** A stack overflow or an allocation bomb aborts the host (the node's rule, F-44). Caps as built differ from the spec's first table: vault 2 MiB / depth 2, manifest depth 3, container 4 MiB / depth 7 (T11); members JSON 512 KiB and 64 UAs (owner 2026-11-06, about three ML-DSA-87 keys fit in 16 KiB); PQZ command 4 MiB (CLI-UAL-0055).
**Cost if wrong.** A cap too low refuses a real request; it shows as `Argument`, never as a wrong result.
**Status.** BUILT: T11 `08edeea3`, `69a6ad74`, `e7d6349d`; fifteen fuzz targets; `fuzz_caps` in CI.
**Source.** [signer spec](../superpowers/specs/2026-11-05-ua-rs-sign.md) §9.3; plan T11, T12 follow-ups, T15e.
Change (2026-12-26, controller call; owner: no, the owner may override; status: SPECIFIED, the code is on branch `after-l4-small`, not compiled; as built the typed data cap is 65,536 and a `proof` argument is held to 65,536 B): the typed data JSON cap is 1,310,720 characters, the node's `POST /v1/op` figure, since a PQZ proof is up to 327,680 B (655,362 characters in hex); its depth and per-field caps stay. A named entry's `proof` argument is at most 524,288 B, every other `bytes` at most 65,536 B ([the table](../clients/ua-libraries.md#entry-argument-bounds)).
