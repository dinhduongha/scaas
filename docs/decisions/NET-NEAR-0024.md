### NET-NEAR-0024 — NEAR: implicit ed25519 lanes at m/44'/397'/0'/0'/i', submit until INCLUDED
- old: — · status: current · owner: no · date: 2026-10-28 · normative: networks/near.md#NET-NEAR-0024 · superseded-by: —

**Rule.** Lane keys fully hardened (controller call 2026-10-28: ed25519 SLIP-10 has no non-hardened derivation), lane
= the implicit account of the key, registered on every token at deploy; one transaction in flight per lane; `submit`
and `relay_timeout` use `wait_until = INCLUDED` (T19 node fix 1 and ruling m3). Status: BUILT (`3a53404e`,
`43782d33`, `8c58cf8a`).
**Why.** A `NONE` send of a stale-nonce transaction is answered as success and dropped, so `Rejected` never came and the
job died at expiry.
**Cost if wrong.** One block of latency per submit.
**Source.** spec §3.7, §11; near-algorand Task 16 and 19 reports.
