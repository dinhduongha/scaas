### NET-ALL-0002 — Contract-level meta-tx default on every network
- old: R30, UD:§1:eip1776, UD:§21.5 · status: current · owner: yes · date: 2026-10-08 · normative: networks/README.md#NET-ALL-0002 · superseded-by: —

Change: on EVM and Hedera the gateway runs a transfer, a payment or an allowlisted self-call of the token itself, never a call to another contract; signature-authorised entry points are named `mtx…`. Source add: §2 A1–A3, §3 MG-1, MG-3.
Change (2026-10-08): `mtxExecute` runs only allowlisted self-calls and token transfers/payments are `MetaTransfer`s (CTR-MTX-0023); the non-EVM families sign the same two kinds (NET-ALL-0026) and name signed entries `mtx` in their case (NET-ALL-0028). Source add: `history/specs/2026-10-08-nonevm-metacall-design.md` §3 NM-1, NM-2.
