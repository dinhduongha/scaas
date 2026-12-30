### CLI-APP-0005 — App builds and decodes every signed byte
- old: R154 · status: superseded · owner: no · date: 2026-10-06 · normative: — · superseded-by: CLI-SDK-0008, CLI-SGN-0027

**Why.** Display and bytes cannot diverge silently; one JS implementation is shared with portals.
**Cost if wrong.** clientkeys grows to all families.
**Source.** [history/specs/2026-10-06-scaas-app-design.md](../history/specs/2026-10-06-scaas-app-design.md) line 108.

**Superseded 2026-12-30** (owner 2026-12-30: the end-user dApp moves to scaas-app, this repository keeps the node console). The SDK's one entry point per signed struct with its review of every field ([CLI-SDK-0008](CLI-SDK-0008.md)) is the rule for every client; `clientkeys`' check-then-sign ([CLI-SGN-0027](CLI-SGN-0027.md)) stands for the JS reference. The text as it stood: [history](../history/specs/2026-12-30-app-console-and-dapp.md). The id is not reused.
