### NET-SUI-0016 — Signed Sui payloads encoded byte-identical in every client language
- old: R261 · status: current · owner: no · date: 2026-10-08 · normative: networks/sui.md#NET-SUI-0016 · superseded-by: —

**Rule.** Every signed Sui payload (target `MetaCall`/`MetaTransfer`, built `KeyOp`) is encoded in every client language byte-identical to Move, with the domain as a parameter.
**Why.** One encoding for every language, so clients can check a KeyOp locally before submitting it (CLI-APP-0009).
**Source.** [history/specs/2026-10-06-signers-followups.md](../history/specs/2026-10-06-signers-followups.md) line 200.
Change (2026-10-08): the rule covers every signed Sui payload, the target `MetaCall`/`MetaTransfer` (NET-SUI-0018) as the built `KeyOp`. Source add: `history/specs/2026-10-08-nonevm-metacall-design.md` §3 NM-3.
