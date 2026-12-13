### NET-NEAR-0030 — NEAR DEX: a router-paid settle never releases the fee for a no-op
- old: — · status: current · owner: no · date: 2026-10-29 · normative: networks/near.md#NET-NEAR-0030 · superseded-by: —

**Rule.** Final review ruling 1 (controller call 2026-10-29, owner may override): `settle` refuses (panics, so a router
refunds the payer) (a) a leg deposit share below `LEG_STORAGE_MAX_BYTES` × the byte cost — 2,200 B, the worst case
(a lazily opened 12-member msig record holding 8 origins of 128 B 1,591 B + the order record 147 B + the DEX's and the
receiver's registrations 2 × 125 B) measured at 1,988 B and pinned +10 % — and (b) a submit within `SETTLE_MARGIN_S` =
60 s of the earliest order expiry or leg op `valid_until` (both are refused at the token after them). Each token
returns its leg's excess to the transaction signer; the node attaches entry + 2 yocto + 2 × max(the larger leg, the
pin). Status: BUILT (`3ab2c3e3`).
**Why.** `target_deposit` is relayer-chosen and outside `ref`, and the router releases the fee on the settle receipt's
own success: any relayer could relay a settle whose legs both return `false` (or land after expiry) and collect the
open-mode fee for a no-op (owner rule: no fee for a no-op, CTR-MTX-0016).
**Cost if wrong.** An honest settle attaches ≈ 0.044 NEAR more (refunded to the lane); a leg larger than the pin
(only if the token's caps rise) would be refused until the pin is raised.
**Source.** near-algorand final review part 1 I1; `smartcontracts/near/runs/2026-10-29-near-final-fix-red.txt`,
`…/2026-10-29-near-final-fix.txt`.
