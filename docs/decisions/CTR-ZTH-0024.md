### CTR-ZTH-0024 — Client balance-cache key includes the chain
- old: RS2-25 · status: current · owner: no · date: 2026-10-07 · normative: contracts/zether.md#CTR-ZTH-0024 · superseded-by: —

**Why.** The client balance-cache key includes the chain, so two chains with the same token address do not mix balances.
**Cost if wrong.** A shared cache shows wrong balances after a chain switch.
**Source.** `history/specs/2026-10-03-zether-design.md:676`
Change (2026-12-02, core L0 review 2026-12-02; the review table and work order approved by the owner 2026-12-02; M25, Codex D-10; owner 2026-12-02: docs only this round): the rule states that the chain-bound key is not built (the built key is `ua:token`) and names the three places that change together (`clientkeys`, `zether-prover` `state.rs`, the reader's `--cache-box`); the owner schedules that byte-format change separately.
