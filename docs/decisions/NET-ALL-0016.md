### NET-ALL-0016 — Never case-fold base58 addresses or ids
- old: net-solana:L11 · status: current · owner: no · date: 2026-10-04 · normative: networks/README.md#NET-ALL-0016 · superseded-by: —

**Rule.** Base58 addresses and ids are never case-folded.
**Why.** Base58 is case-sensitive, and the ERP normalised addresses and transaction hashes with `.lower()`, which corrupts Solana addresses; transaction ids are therefore carried as `0x` plus 128 hex digits, which survive lowercasing.
**Source.** [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 51.
