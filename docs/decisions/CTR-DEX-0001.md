### CTR-DEX-0001 — Complete DEX with token-verified orders and no allowances for SCaaS tokens
- old: R35(contract) · status: current · owner: yes · date: 2026-10-08 · normative: contracts/dex.md#CTR-DEX-0001 · superseded-by: —

**Why.** An off-chain persistent book with on-chain settlement gives exchange UX without custody. The owner moved order verification into the sell token (role-free `TradeOrder`, funds only into the named DEX), kept both paths, and made the DEX pay out and end every call with unchanged balances; the fee rate is the signed one.
**Cost if wrong.** Trusting the book for prices would let the operator fill against users; DEX allowances keep EOA approvals alive.
**Source.** `history/specs/2026-10-03-blockchain-round3-design.md:554`; `history/specs/2026-10-07-metatx-generic.md` §2 A7, A10, §3 MG-8.
Change (2026-10-08): the same `TradeOrder`s can also be executed against AMM pools — multi-hop routes, cycles — through `mtxExchange` (CTR-DEX-0020), with the surplus paid to the signers (CTR-DEX-0021). Source add: `history/specs/2026-10-08-dex-exchange-design.md` §1, §2 S3, §3 DS-1.
