### CLI-PQC-0014 — No skipped message key is kept; a verified message is read at any counter up to 2^20 steps past the nearest held chain position
- old: — · status: current · owner: no · date: 2026-11-17 · normative: clients/pqchat-core.md#CLI-PQC-0014 · superseded-by: —

**Rule.** (Summary; normative [pqchat-core.md](../clients/pqchat-core.md#CLI-PQC-0014).) Within UA-7 §6.3's bound (at most 2,000 skipped keys kept per chain), this client keeps none: a message key is derived from `K` when its message arrives, by one `ua-rs` call that advances a chain position; the walk runs only after the signature and membership checks and goes at most 2^20 steps from the nearest held position (beyond: unreadable on the device, `too-far`); positions are a bounded cache per session. No UA-7 change.
**Status.** SPECIFIED. UNAUDITED.
**Why.** A fresh device starts every chain at 0; under the reference's 2,000-step bound it could not read the latest messages of a long epoch, and skipped-key handles let one member fill the shared arena with new device ids. No secret is lost: `K` is held while unlocked and derived again from the seed and the chain.
**Cost if wrong.** A restored phone that shows nothing of a long 1:1 epoch, or an app whose reading stops when one member opens many chains.
**Source.** coordinator call K2, 2026-11-17, on Fable's review of `3a5ece097` (K2, P1; K6, K21); the owner may override; [spec](../superpowers/specs/2026-11-17-pqchat-core.md) §4, §10.
