### CTR-UA-0066 — One principle on every family: a later deployment may verify an earlier one's records, writing nothing
- old: — · status: current · owner: no · date: 2026-11-19 · normative: contracts/accounts.md#CTR-UA-0066 · superseded-by: —

**Rule.** (Summary; the normative text is [accounts.md](../contracts/accounts.md#CTR-UA-0066).) A later registry or verifier deployment may verify, through its own verifier, records an earlier deployment holds for the same kind; equivalence as CTR-UA-0062; nothing deployed is upgraded.
**Status.** EVM BUILT; Soroban, Solana, Move, TON, Cosmos, NEAR and Algorand PLANNED, each in its own round.
**Why.** One rule on every chain; immutable deployments still reach a later verifier.
**Cost if wrong.** A family without the principle keeps its first verifier for the life of a record.
**Source.** spec `superpowers/specs/2026-11-19-registry-verify-only-kinds.md` revision 4; the owner's rulings under [CTR-UA-0058](../contracts/accounts.md#CTR-UA-0058) (§12, a proposal).
