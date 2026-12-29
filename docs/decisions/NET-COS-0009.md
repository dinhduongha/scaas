### NET-COS-0009 — Cosmos passkey checks stored rpIdHash and origins
- old: R9-6 · status: current · owner: no · date: 2026-10-07 · normative: networks/cosmos.md#NET-COS-0009 · superseded-by: —

**Rule.** The Cosmos passkey verifier checks the stored relying-party hashes and origins.
**Why.** The verifier checked only the UP flag, `type` and `challenge`, with no relying-party hash, origin or UV check, so an assertion made for another site was accepted.
**Source.** [history/specs/2026-10-03-net-cosmos.md](../history/specs/2026-10-03-net-cosmos.md) line 246.
