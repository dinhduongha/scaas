### CTR-DEX-0013 — TradeOrder: one role-free struct for every leg
- old: — · status: current · owner: yes · date: 2026-10-08 · normative: contracts/dex.md#CTR-DEX-0013 · superseded-by: —

**Why.** The owner modernized the earlier `MtxTradeOrder` with the old field names: `from`, `receiveToken`, `amount`, `receiveAmount`, `minFill`, `fee`, `relayer` (the matching party), `dex` (the only puller and recipient), `destination` (accepted by the owner), `flags`, `batch`, `nonce`, `validUntil`, signed in the sell token's salted domain. No role and no counterparty field: taker or maker is arranged at settlement, and `relayer` decides who may match.
**Cost if wrong.** Role fields freeze an order's side; a counterparty field duplicates `relayer`; an unsigned price on escrow legs lets the DEX set it.
**Source.** `history/specs/2026-10-07-metatx-generic.md` §2 A10, A12, A14, §3 MG-8.1.

Change (2026-10-31, owner ruling on the typed-signing plan): **`TradeOrder.batch` and `nonce` keep their names in Part C.** They are the order lane (`minNonce`), separate from the meta-tx lane (`nonces`), so the named entries' `Envelope.batch` / `nonce` do not rename or merge them. Why: the fields already say what they are in the order's own struct, and a rename would churn every order digest and vector for nothing. Cost if wrong: two different lanes share a field name, told apart by the struct. Status: decided; no code change.
Change (2026-11-10, the `ua*` / `mtx*` merge, [CTR-MTX-0030](../contracts/metatx.md#CTR-MTX-0030), spec row R37; status: BUILT on branch `ua-mtx-merge`, UNAUDITED): `TradeOrder` for every outside leg; a SCaaS token leg is a `UATradeOrder` ([CTR-DEX-0026](../contracts/dex.md#CTR-DEX-0026) shape 1).
