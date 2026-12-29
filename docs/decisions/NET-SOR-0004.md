### NET-SOR-0004 — __check_auth checks auth contexts per key
- old: R8-8 · status: current · owner: yes · date: 2026-10-08 · normative: networks/soroban.md#NET-SOR-0004 · superseded-by: —

**Rule.** `__check_auth` checks every auth context against the key's `(contract, function)` allowlist.
**Why.** Soroban host authorization is generic (any function that calls `require_auth`), so restriction, not dispatch, is the missing part once every gasless function is an `mtx_` entry (NET-ALL-0027); the allowlist aligns with the universal account's key purposes (CTR-UA-0010).
**Cost if wrong.** Any one passkey can add an attacker's key to the account.
**Source.** [history/specs/2026-10-03-net-soroban.md](../history/specs/2026-10-03-net-soroban.md) line 97.
Change (2026-10-08): no longer a seam — `__check_auth` checks every auth context against the key's `(contract, function)` allowlist (owner, via NET-ALL-0027); Transitional (BUILT): contexts ignored. Source add: `history/specs/2026-10-08-nonevm-metacall-design.md` §3 NM-2, §5.
