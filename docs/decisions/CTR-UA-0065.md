### CTR-UA-0065 — The node, indexers, the SDK and clients address the registry line
- old: — · status: current · owner: yes · date: 2026-11-19 · normative: contracts/accounts.md#CTR-UA-0065 · superseded-by: —

**Rule.** (Summary; the normative text is [accounts.md](../contracts/accounts.md#CTR-UA-0065).) Node `ua_registries` (validated on chain at start, `UA_LINE_*`), `Rule::UaRegistry` the line's set, `UA_VERIFY_ONLY` and `UA_WRONG_GENERATION` before sending with the target named, NODE-JOB-0029's target the holder and `UA_KEY_NOT_CACHEABLE`, the send limit up to `txGasCap()`, `UA_VERIFY_GAS` queued; the indexer over every generation and the duplicate-hash flag; SDK targets `kindHome` / `holderOf` / `pqzHomeOf`, verify rows keyed by chain, registry and kind with path, depth and write path as columns; clients check the target against a `kindHome` the caller passes.
**Status.** Node BUILT (`d019be659`, `e6268a472`); scaas-sdk BUILT (`535bf1dcb`); clients' target check BUILT (`ff732ade0`,
`9cac74ea0`, `afbc160f2`; the ua-rs bindings' export PLANNED).
**Why.** The node is open: relaying a write to any generation is its guarantee, and a job sent to the wrong generation is refused by name, never `dead` silently.
**Cost if wrong.** Config shape change: an operator on `ua_registry` is refused at load until the list is written.
**Source.** spec `superpowers/specs/2026-11-19-registry-verify-only-kinds.md` revision 4; the owner's rulings under [CTR-UA-0058](../contracts/accounts.md#CTR-UA-0058) (R8 Q8 / Q9, R10, W2, P19; plan C6).
