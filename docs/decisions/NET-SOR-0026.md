### NET-SOR-0026 — No post-quantum Zether (PQZ) on Soroban
- old: — · status: current · owner: yes · date: 2026-10-30 · normative: networks/soroban.md#NET-SOR-0026 · superseded-by: —

**Rule.** There is no PQZ verifier and no PQZ token on Soroban; Part B stores PQZ attributes unproven, with the key and proof bytes in contract state.
**Why.** No ciphertext ever exists on Soroban, so the never-lose rule (owner 2026-10-21) is met vacuously; the PQZ key and proof live in state, not only as hashes (UA8-D20, D21).
**Cost if wrong.** None found.

**Spec rows recorded here** (UA-Soroban spec §0):
- **S13b — PQZ (post-quantum Zether)** (who: owner (UA-8 P8, P10; never-lose rule); status: specified, Part B, not built). Options: —. Choice and why: **none on Soroban**: no PQZ verifier and no PQZ token there. Part B stores PQZ attributes unproven (UA8-D20 / D21) in full; no PQZ ciphertext ever exists on Soroban, so "never lose ciphertext" is met vacuously, and the PQZ key and proof bytes live in state, not only as hashes (§6). Cost if wrong: —.

**Source.** owner (UA-8 P8, P10); the UA-Soroban spec `superpowers/specs/2026-10-30-ua-soroban-design.md` and plan `superpowers/plans/2026-10-30-ua-soroban.md`; branch `ua-soroban`

Change (2026-11-01, ua8-soroban B2, B3, B8): the unproven storage is built (the key in `PqzK(ua)`, the proof in `PqzP(ua)`, `proven = false`, never only a hash; NET-SOR-0027); no PQZ verifier or PQZ token is built, and classical Zether stays a separate item (NET-SOR-0025).
