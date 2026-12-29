### CLI-MTX-0009 — `scaas-matrix` bounds its own decodes and queues
- old: — · status: current · owner: no · date: 2026-11-27 · normative: clients/scaas-matrix.md#CLI-MTX-0009 · superseded-by: —

**Rule.** (Summary; normative [scaas-matrix.md](../clients/scaas-matrix.md#CLI-MTX-0009).) Session record 8 KiB, settings 4 KiB, 4,096 PqChat marks, text 60,000 bytes, pages of 100 events, PqChat events above 65,536 bytes dropped, an update queue of 1,024 with `Lagged`; server JSON through ruma (depth 128); the answer size of a homeserver not yet bounded (spec O3).
**Status.** BUILT on branch `scaas-matrix`, the answer-size bound open (matrix-sdk 0.19.1 reads each answer whole; reqwest 0.13's connector hook returns a sealed type; spec §10) (unit, profile and Synapse e2e tests; mutants in `clients/scaas-matrix/runs/`). UNAUDITED.
**Why.** AGENTS.md: bound every untrusted decode by length and depth.
**Cost if wrong.** Memory or stack exhaustion from a hostile homeserver or a damaged store.
**Source.** Controller call 2026-11-27 (`scaas-matrix` round; owner may override); [spec](../superpowers/specs/2026-11-27-scaas-matrix.md) §10.

Change (controller 2026-11-27, Fable's review of `c414f6eaa` applied; owner: no, owner may override; status: BUILT on branch `scaas-matrix`, UNAUDITED): no retry (`disable_retry`), an HTTP client without decompression with 20 s connect and 60 s read timeouts beside the 90 s request timeout, sync rounds at least 1 s apart; `SessionInvalid` and PqChat gaps kept beside the queue (`Update::PqChatGap`, `Update::Gap` for a limited timeline, `Update::SyncFailing`); the reason of the open answer-size gap restated: reqwest 0.13 has no body-size option and its connector hook returns a sealed type, matrix-sdk reads each answer whole (A-3, A-7, A-13, D-12, E-5, E-6, E-8, E-9).
