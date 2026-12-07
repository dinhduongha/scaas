### NET-EVM-0003 — First target chain is the private PoA chain
- old: UD:§16, UD:§16:roadmap · status: current · owner: yes · date: 2026-08-30 · normative: networks/evm.md#NET-EVM-0003 · superseded-by: —

**Rule.** The first target chain is the private PoA chain; public chains follow, and CI builds the `scaas-testnet` profile.
**Why.** Owner decision: the private chain goes first because gas is not a constraint there (minimum gas price 0) and its Prague fork has EIP-2537 BLS12-381 from genesis, which confidential transfers need.
**Source.** [research/_USER-DECISIONS.md](../research/_USER-DECISIONS.md) line 889; [research/_USER-DECISIONS.md](../research/_USER-DECISIONS.md) line 929.
