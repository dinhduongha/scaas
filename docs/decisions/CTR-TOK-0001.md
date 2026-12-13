### CTR-TOK-0001 — Only contracts call approve, are spenders, or call transferFrom
- old: R26 · status: current · owner: yes · date: 2026-10-08 · normative: contracts/token-wrappers.md#CTR-TOK-0001 · superseded-by: —

Change (2026-10-13): owner — a Universal Account never grants or holds an allowance either (no `uaApprove`); contracts move a UA's funds only against signed, named intents (CTR-UA-0027). Source add: owner, 2026-10-13; `history/specs/2026-10-13-ua-parity-design.md` §4.4, UP-10, Q2.

**Why.** An allowance held or granted by an EOA is the classic drain vector; the owner narrowed the rule to the **caller** of `approve` as well, so an EOA never holds or grants an allowance on a SCaaS token in any form (no meta-tx `approve`, no permit). Contract accounts approve through their own call path, where their guards run; a `TradeOrder`'s `dex` must be a contract and nothing more (owner-accepted residual risk, CTR-DEX-0019). Outside tokens are not ours: an EOA may approve our wrapper on USDT.
**Cost if wrong.** EOA phishing approvals drain balances; a gasless ERC-1271 `approve` would bypass Safe guards and thresholds.
**Source.** `history/specs/2026-10-03-blockchain-payments-addendum-wallets.md:198`. Owner: the spender is a contract; `history/specs/2026-10-07-metatx-generic.md` §2 A5, A6, §3 MG-7, §8 Q5.
Change (2026-11-09, group 3i, owner Q1–Q5): a contract that must take a payer's SCaaS tokens into its custody uses a service pull ([CTR-MTX-0032](../contracts/metatx.md#CTR-MTX-0032)), never an allowance. Status: BUILT on the EVM (T77 `b9b130bb`: the token side unchanged, the reference service test only).
