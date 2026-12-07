### NET-ALG-0021 — Algorand: encodings fixed by the vector generator
- old: — · status: current · owner: no · date: 2026-10-28 · normative: networks/algorand.md#NET-ALG-0021 · superseded-by: —

**Rule.** `MetaOp` v1 as an ARC-4 static tuple, digest `sha256` (controller call); generator choices (Task 3,
controller 2026-10-28, recorded in spec §11): every `u16` length in `call` big-endian, box value widths 32 B, fixed
placeholder app ids 1001–1003 replaced by the deploying tasks; salt = the payment op's `extra`. Status: BUILT
(`ed837c6b`, `302a33d7`).
**Why.** One vector file for the apps, the adapter and the clients.
**Cost if wrong.** A vector regeneration.
**Source.** spec §2, §11; near-algorand Task 3 report.
