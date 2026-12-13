### NET-HED-0011 — Call HIP-632 system contract with CALL
- old: R6-6 · status: current · owner: no · date: 2026-10-07 · normative: networks/hedera.md#NET-HED-0011 · superseded-by: —

**Rule.** The HIP-632 system contract is called with `CALL`, never `STATICCALL`.
**Why.** The `isAuthorizedRaw` call does not allow a static frame, and the system contract halts inside one; on testnet the same call returned `ok = false` with no data under STATICCALL and a real answer under CALL.
**Cost if wrong.** Every ED25519 signature reads as not authorised.
**Source.** [history/specs/2026-10-03-net-hedera.md](../history/specs/2026-10-03-net-hedera.md) line 298.
