### CTR-ZTH-0036 — chainUid in every chain-bound Zether digest
- old: — · status: current · owner: no · date: 2026-10-08 · normative: contracts/zether.md#CTR-ZTH-0036 · superseded-by: —

**Why.** The statement header, envelope binding, disclosure challenge, rollover and mode digests and `entryRef` carry `chainUid` beside `chainid`, and the built registry takes it in its PoP; a re-created chain restarts `modeNonce`, `accSeq`, `sendCounter` and block numbers, so without it captured signatures and proofs would replay there.
**Cost if wrong.** A mode or rollover signature, or a proof, replays on a chain that reuses the chain id.
**Source.** `history/specs/2026-10-07-metatx-generic.md` §3 MG-4, §13 (N-M4).
