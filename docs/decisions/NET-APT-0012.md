### NET-APT-0012 — Mandate opened by Account key
- old: RS11-11 · status: current · owner: no · date: 2026-10-04 · normative: networks/aptos.md#NET-APT-0012 · superseded-by: —

**Rule.** An Aptos mandate is opened by an Account key's signature, funded by an ordinary `pay`, and its `pay_ref` entries are prunable.
**Why.** Opening by an Account key's signature needs no native transaction from the owner, so it costs the owner no gas and takes no subject sequence (NET-ALL-0002); a plain `pay` funds it because the mandate's balance is its own primary store.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 666.
