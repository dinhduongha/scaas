### NET-APT-0017 — Passkey precomputed P-256 table
- old: RS11-17 · status: current · owner: no · date: 2026-10-04 · normative: networks/aptos.md#NET-APT-0017 · superseded-by: —

**Rule.** A passkey key is stored with its precomputed `p256::table`
**Why.** Precomputing the table once at registration makes each signature about 400 gas cheaper, which lets a `dex::settle` that matches two passkey orders fit the per-transaction execution gas cap.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 679.
