### CTR-TOK-0009 — NormalToken holder burn, renounceable minter
- old: R141 · status: current · owner: no · date: 2026-10-06 · normative: contracts/token-wrappers.md#CTR-TOK-0009 · superseded-by: —

**Why.** A `NormalToken` lets holders burn and its minter retire, which matches self-issued tokens; both are now the flags `BURNABLE` and `MINTABLE`, the minter a granted role whose holder may `renounceRole` ([CTR-TOK-0022](../contracts/token-wrappers.md#CTR-TOK-0022)).
**Cost if wrong.** A non-renounceable minter is a permanent admin key.
**Source.** `history/specs/2026-10-06-token-wrappers-v2.md:135`
