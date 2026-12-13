### CTR-UA-0067 — A factory accepts one registry line: the router's registry or a registry whose predecessor chain reaches it
- old: — · status: current · owner: yes · date: 2026-11-19 · normative: contracts/accounts.md#CTR-UA-0067 · superseded-by: —

**Rule.** (Summary; the normative text is [accounts.md](../contracts/accounts.md#CTR-UA-0067).) `OpenFactory`'s env check accepts `env.registry` 0, the router's registry, or one whose `lineReaches(router's registry)` answers exactly one word 1 (a bounded walk of at most 15 steps, each a contract, the same `smartKeyCloneHash`); `chainUid` as before; else `EnvRegistryMismatch`.
**Status.** BUILT on EVM: `098c30feb` (`OpenFactory` 34,999 → 35,238 B, 48 B under its T-1 line). UNAUDITED.
**Why.** A release can bind a later generation without an admin key or a stored list; governance publishes the env.
**Cost if wrong.** The `SmartKeyAccount` implementation is frozen for a factory's line; a sibling line is accepted where governance names it.
**Source.** spec `superpowers/specs/2026-11-19-registry-verify-only-kinds.md` revision 4; the owner's rulings under [CTR-UA-0058](../contracts/accounts.md#CTR-UA-0058) (R1, R10, P4); admin-not-owner §13.4 changed on landing (one registry line per factory).
