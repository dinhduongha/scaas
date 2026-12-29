### NET-COS-0002 — Cosmos CW20 + ADR-036, no authz
- old: R66 · status: current · owner: no · date: 2026-10-07 · normative: networks/cosmos.md#NET-COS-0002 · superseded-by: —

**Rule.** Cosmos = a CW20 token with a contract-level meta operation signed through ADR-036; `x/authz` is never used and `x/feegrant` is only a seam.
**Why.** An `x/authz` grantee would be the relayer, an ordinary account, which breaks the owner rule that only contracts are spenders; a contract grantee is unnecessary because the funds already sit in the contract.
**Source.** [history/specs/2026-10-03-blockchain-round3-design.md](../history/specs/2026-10-03-blockchain-round3-design.md) line 539.
