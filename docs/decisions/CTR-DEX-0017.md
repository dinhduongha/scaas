### CTR-DEX-0017 — One signed fee rate; the DEX distributes it per the admin split
- old: — · status: current · owner: yes · date: 2026-10-08 · normative: contracts/dex.md#CTR-DEX-0017 · superseded-by: —

**Why.** The owner kept one fee field, `fee` (ppm, ≤ 1 %), on what the signer receives in any role; the DEX charges at most that, once per order per settlement, and splits it at once between the submitting relayer and the treasury. There is no separate relayer fee; maker/taker pricing is node intake policy.
**Cost if wrong.** Several fee fields multiply what a signer must check; fees kept in the DEX break conservation.
**Source.** `history/specs/2026-10-07-metatx-generic.md` §2 A15, §3 MG-8.3.
Change (2026-10-27): **review C6-8 (controller ruling of P2b-1, owner may override)**: `FeeSplitInvalid` refuses a treasury of 0 or the DEX at `initialize` / `setFeeSplit` unless the relayer share is 100 %, so no share can stay in the DEX; the `FeeWouldStick` check the first design named is not built (P2b-1, `27b9e92a`; conservation backstops). Status: **done** (built in P2b-1; recorded in review2 T8).
