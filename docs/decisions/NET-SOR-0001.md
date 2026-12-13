### NET-SOR-0001 — Soroban native auth as meta-tx; fee-bump
- old: R65 · status: current · owner: no · date: 2026-10-07 · normative: networks/soroban.md#NET-SOR-0001 · superseded-by: —

**Rule.** On Soroban the contract-level meta operation is the native Soroban authorization; a relayer lane is the transaction source, and fee-bump lets one lane pay for all.
**Why.** A Soroban authorization entry already is a contract-level verifier with a non-sequential nonce and a domain-separated preimage, so no second verifier is written and the subject's sequence never orders anything.
**Source.** [history/specs/2026-10-03-blockchain-round3-design.md](../history/specs/2026-10-03-blockchain-round3-design.md) line 538.
