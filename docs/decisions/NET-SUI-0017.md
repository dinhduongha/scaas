### NET-SUI-0017 — One generator run feeds every vector
- old: R262 · status: current · owner: no · date: 2026-10-06 · normative: networks/sui.md#NET-SUI-0017 · superseded-by: —

**Rule.** One generator run feeds every language's Sui vectors.
**Why.** ECDSA signatures are random per run, so vectors from separate runs never match; before this the cross-language vector was only a comment.
**Source.** [history/specs/2026-10-06-signers-followups.md](../history/specs/2026-10-06-signers-followups.md) line 208.
