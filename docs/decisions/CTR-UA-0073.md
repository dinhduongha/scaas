### CTR-UA-0073 — A contract serves the UAs of its env's registry generation and older ones, never later ones
- old: — · status: current · owner: yes · date: 2026-11-24 · normative: contracts/accounts.md#CTR-UA-0073 · superseded-by: —

**Rule.** (Summary; normative [accounts.md](../contracts/accounts.md#CTR-UA-0073).)
- A contract reads signers and derived receivers from the registry in its env, and the registry line walks back only.
- A UA held only in a later generation cannot receive from, sign on, or hold a role on a contract with an older env; the
  call is refused and nothing is lost.
- G1 ([CTR-GOV-0033](../contracts/token-wrappers.md#CTR-GOV-0033)) follows the same rule for governance.
- A UA whose kind the older generation supports registers there too, with the same id. A kind only a later generation
  has works only on contracts of that env or a later one.

**Status.** BUILT (the code already behaves so: `MtxPipelineLib` `kindOf` on the env registry, `UANotRegistered`). UNAUDITED.
**Why.** A forward walk (G2) or a registrar pointer to the newest generation (G1′) would let a registry or the registrar
reach every deployed contract. The owner rejected both, so older contracts stay on their generation.
**Cost if wrong.** A user cannot pay a newer-kind UA from an older token; clients must explain why ([CLI-SDK-0034](../clients/scaas-sdk.md#CLI-SDK-0034)).
**Source.** Owner 2026-11-24: that is, the interaction with Gen-2 UAs; then: record it, after the controller showed that a Gen-1 token refuses a Gen-2-only receiver with `UANotRegistered`.
