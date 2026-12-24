### CLI-SDK-0040 — A preview of a decrypting operation shows in no request and leaves nothing behind
- old: — · status: current · owner: no · date: 2026-12-24 · normative: clients/scaas-sdk.md#CLI-SDK-0040 · superseded-by: —

**Rule.** (Summary; normative [scaas-sdk.md](../clients/scaas-sdk.md#CLI-SDK-0040).) The requests of a decrypting `prepare` are the same for a proof made and refused and its quote makes none; a preview that is not submitted leaves no row and no sealed record; on wasm32 the watch is paused from its start to `submit` or `Op::end_preview`.
**Status.** BUILT on branch `zether-pool-l4-build` for the hidden deposit, the ragequit and the exit proof; the withdraws PLANNED. UNAUDITED.
**Why.** ARCH-POS-0013: what a preview's outcome changes in the traffic or the store tells a node or a profile's reader something of a decryption.
**Cost if wrong.** A node learns by the timing or the number of the requests whether a note or a balance opened.
**Source.** BCF-0001, BCF-0003, BCF-0005, BCF-0006 (owner 2026-12-08 for the pause) and OPL-0007; the L4 plan's Tasks 29 and 30.
