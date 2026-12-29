### NET-SOL-0028 — Mandate delegate ed25519; revoke and close
- old: RS12-11a · status: current · owner: no · date: 2026-10-04 · normative: networks/solana.md#NET-SOL-0028 · superseded-by: —

**Rule.** The mandate delegate is ed25519; revoke only sets a flag; close returns the passed token accounts and closes the PDA.
**Why.** The delegate is a platform service or HSM key and passkeys do not run on servers; splitting revoke from close settled a review finding that the two contradicted each other.
**Source.** [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 884.
