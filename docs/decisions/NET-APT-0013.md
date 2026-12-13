### NET-APT-0013 — No disk tx journal on Aptos
- old: RS11-12 · status: current · owner: no · date: 2026-10-04 · normative: networks/aptos.md#NET-APT-0013 · superseded-by: —

**Rule.** No disk transaction journal on Aptos.
**Why.** The chain runs each (lane, sequence) exactly once and Aptos has no version-based object lock like Sui (NET-SUI-0010), so two different transactions signed on one sequence after a restart lock nothing: at most one lands, and the contract refuses a used digest.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 667.
