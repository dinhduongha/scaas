### NET-ALL-0027 — Verify generically, dispatch statically
- old: — · status: current · owner: yes · date: 2026-10-08 · normative: networks/README.md#NET-ALL-0027 · superseded-by: —

**Why.** Move has no call by name and Solana declares every account up front, so the shared part is a per-family verifier library; each gasless function is a typed entry that calls it with its own name and argument hash; CosmWasm and GRAM use one `MtxExecute` message with internal dispatch. Owner: OK (2026-10-08).
**Cost if wrong.** One dispatching entry would need dynamic dispatch Move lacks, or a write-set Solana cannot declare.
**Source.** `history/specs/2026-10-08-nonevm-metacall-design.md` §2, §3 NM-2, NM-4, §6 Q2.
