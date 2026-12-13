### CLI-PQC-0001 — `pqchat-core` is an app core above `scaas-sdk`: it depends on the SDK and on the app's Matrix client, and the SDK names no chat
- old: — · status: current · owner: yes · date: 2026-11-17 · normative: clients/pqchat-core.md#CLI-PQC-0001 · superseded-by: —

**Rule.** (Summary; normative [pqchat-core.md](../clients/pqchat-core.md#CLI-PQC-0001).) `pqchat-core` depends on `scaas-sdk`'s app-core surface and on nothing else that touches a key, a node or Matrix (no `scaas-ua`, `scaas-rpc` or Matrix SDK; a `cargo tree` test); it reaches the app's live Matrix client through a transport trait the app's Matrix crate implements; it holds no cryptography and no hash or decoder of a signed byte format; in scaas-app it is the feature `pqchat` of `app-core-rust`.
**Status.** SPECIFIED, nothing built (plan `2026-11-17-pqchat-core`). UNAUDITED.
**Why.** The owner reversed the dependency for `pqchat-core` as for `pqvault-core`: the SDK is the generic platform, app cores sit above it, and one library per app links them.
**Cost if wrong.** Chat logic inside the SDK, or key operations inside the app core.
**Source.** owner 2026-11-17: pqchat-core's dependency reversed the same way too, and the scaas-app contract's section 12 (`pqchat` feature of `app-core-rust`), relayed by the coordinator; [spec](../superpowers/specs/2026-11-17-pqchat-core.md) §1, §3.

Change (2026-11-17, Fable's review of `3a5ece097` applied; status: SPECIFIED): the SDK features are both named, the app-core surface and the one carrying the `PqChat` record entries (`app-core`, `pqchat-records` in the SDK spec on branch `scaas-sdk`), and padding and the canonical JSON of a content or of `sealedInfo` join the byte formats the crate does not hold (K15, K29).
