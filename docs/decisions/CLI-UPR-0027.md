### CLI-UPR-0027 — An import is two calls: a preview of everything in the file, then the import of the user's choices
- old: — · status: current · owner: no · date: 2026-11-27 · normative: clients/scaas-sdk.md#CLI-UPR-0027 · superseded-by: —

**Rule.** (Summary; normative [scaas-sdk.md](../clients/scaas-sdk.md#CLI-UPR-0027).) `import_preview(source, export_passphrase)` verifies and opens the whole file, builds the new profile in a temporary directory under its own lock and returns the name, the hidden flag, the counts and every setting with an item id, kept ones included; `import(review, choices, profile_passphrase, name)` seals and commits under the root lock by one rename and the row.
**Status.** BUILT (plan UP10; commit f17fb2947). UNAUDITED.
**Why.** With one call the client had to choose before it saw the file, so the filter became the client's (CLI-UPR-0002); holding the root lock across the review would hang every other start.
**Cost if wrong.** A client passing "keep all"; every CLI command waiting on an open import dialog.
**Source.** Controller call 2026-11-27 on the round-2 Fable review of the user-profiles spec at `fa51e8275` (R2-A-4, R2-C-2); [spec](../superpowers/specs/2026-11-27-user-profiles.md) §10.1, §11, §19.

Change (controller call 2026-11-27, the round-3 Fable review of `9f2ee89b7`, R3-C-2, round-3 area A P2; owner: no, owner may veto; status: SPECIFIED): old, the preview wrote the opened items into the temporary directory in plain form before any profile passphrase existed; new, the preview keeps the decrypted payload in memory (at most 64 MiB); nothing plain is written to disk; the temporary directory is written only by `import`, sealed under the new profile's key. Why: the operation history sat unsealed on disk for as long as the review was open, and after a crash. Source: controller call 2026-11-27 on the round-3 Fable review of the user-profiles spec at `9f2ee89b7`; [spec](../superpowers/specs/2026-11-27-user-profiles.md) §19.
