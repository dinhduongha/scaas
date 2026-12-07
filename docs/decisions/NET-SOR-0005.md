### NET-SOR-0005 — One signature settles once
- old: R8-3 · status: current · owner: no · date: 2026-10-03 · normative: networks/soroban.md#NET-SOR-0005 · superseded-by: —

**Rule.** One signature settles once.
**Why.** A Soroban auth entry consumes its nonce when used, so a partial fill needs the maker to re-sign the rest; `filled[order_hash]`, whose hash excludes the nonce, stops overfill across the re-signed copies.
**Source.** [history/specs/2026-10-03-net-soroban.md](../history/specs/2026-10-03-net-soroban.md) line 137.
