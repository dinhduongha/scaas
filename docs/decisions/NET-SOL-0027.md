### NET-SOL-0027 — open requires the wallet own signature
- old: RS12-4a · status: current · owner: no · date: 2026-10-04 · normative: networks/solana.md#NET-SOL-0027 · superseded-by: —

**Rule.** `open` requires the wallet's own signature.
**Why.** A permissionless `open(owner)` let anyone pre-open a passkey-first id with an ed25519 key and brick that passkey's Account; opening on someone's behalf is not needed because the first `relay_pay` opens the Account lazily with the owner's signature.
**Source.** [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 883.
