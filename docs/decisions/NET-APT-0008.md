### NET-APT-0008 — Relayer lane ed25519 sequence account
- old: RS11-6 · status: current · owner: no · date: 2026-10-04 · normative: networks/aptos.md#NET-APT-0008 · superseded-by: —

**Rule.** An Aptos relayer lane is an ed25519 account at `m/44'/637'/{i}'/0'/0'` sending sequence-number transactions, one in flight, paying its own fee.
**Why.** A lane's sequence number matches the shared `recover_lane` contract exactly, and one transaction per lane needs no parallel submissions inside a lane; the relayer pays its own fee, so neither fee payer nor orderless transactions are needed.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 659.
