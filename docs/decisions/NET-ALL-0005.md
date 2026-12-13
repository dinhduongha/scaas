### NET-ALL-0005 — Key lifecycle stated per family
- old: CR-R3-6 · status: current · owner: no · date: 2026-10-08 · normative: networks/README.md#NET-ALL-0005 · superseded-by: —

**Rule.** Key rotation and recovery are stated per family; every gap is listed, never implied away.
**Why.** The families do not offer the same lifecycle: a Cosmos passkey account is one key with no rotation, the Soroban guardian is only a seam, and a GRAM passkey cannot rotate and has no guardian, so a single blanket claim would hide real gaps.
**Source.** [history/specs/2026-10-03-blockchain-round3-design.md](../history/specs/2026-10-03-blockchain-round3-design.md) line 679.
Change (2026-10-08): EVM rotation runs through `mtxExecute` signed by the account (CTR-ACC-0010). Source add: `history/specs/2026-10-08-metatx-generic-call-design.md` §3 GC-6.
