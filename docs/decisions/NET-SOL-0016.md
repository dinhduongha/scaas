### NET-SOL-0016 — Lane ed25519 with durable nonce
- old: RS12-14 · status: current · owner: yes · date: 2026-10-04 · normative: networks/solana.md#NET-SOL-0016 · superseded-by: —

**Rule.** A Solana relayer lane is an ed25519 key at `m/44'/501'/{i}'/0'` with its own durable nonce account; `sequence` = the nonce value; one transaction in flight.
**Why.** A durable nonce changes exactly when a transaction using it lands, which matches the shared `recover_lane` rule as written, while blockhash expiry cannot be expressed by the runner's comparison; every rebuild of a job uses the same nonce, so at most one transaction lands.
**Source.** [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 714.
