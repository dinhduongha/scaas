### NET-SOL-0033 — Solana target: MetaCall/MetaTransfer layouts, mtx_ instructions
- old: — · status: current · owner: yes · date: 2026-10-08 · normative: networks/solana.md#NET-SOL-0033 · superseded-by: —

**Why.** The family form of NET-ALL-0026 to NET-ALL-0029: the encoding of both kinds, the verifier, and the map from each built entry and struct to its `mtx` name; programs are immutable, so it ships as a new deployment.
**Cost if wrong.** Clients, node and contract drift on names and encodings per family.
**Source.** `history/specs/2026-10-08-nonevm-metacall-design.md` §3 NM-2, NM-3, NM-5.
