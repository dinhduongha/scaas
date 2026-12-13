### INT-ERP-0013 — ERP verifies ED25519 for long-zero payers
- old: R6-3 · status: current · owner: no · date: 2026-10-03 · normative: integration.md#INT-ERP-0013 · superseded-by: —

**Rule.** Hedera long-zero payers sign with their native ED25519 key.
**Why.** A long-zero `0.0.N` address is an ED25519 account without an EVM alias, and the precompile's EC branch refuses long-zero addresses; the ERP can check the ed25519 signature locally but cannot tell without chain RPC whether the key belongs to the account, so node simulation through HIP-632 decides (INT-ERP-0003).
**Source.** [history/specs/2026-10-03-net-hedera.md](../history/specs/2026-10-03-net-hedera.md) line 293.
