### CTR-DEX-0032 — Markets open by default; bit 29 CLOSED_MARKETS closes them
- old: — · status: current · owner: yes · date: 2026-11-12 · normative: contracts/dex.md#CTR-DEX-0032 · superseded-by: —

**Rule.** A new SCaaS bit, 29 `CLOSED_MARKETS`, a capability of `SCaaSDex` (no holder), off by default. Off: `mtxSettle`
and the hybrids settle any pair with no `setMarket`, and the exchange path takes any token (no `TokenNotKnown`). On:
today's rule, listed pairs (`MarketNotListed`) and known tokens only. `setMarket` stays. The exchange path's target list is
open by default as well: `DexConfig.listedOnly` false in every script and example; `setListedOnly` stays. Self-trade and the
relayer checks are unchanged. The fee-on-transfer guard of an open market is conservation (fail closed). A pair never listed
has no kind record, so the DEX reads the kind from the factory at use ([CTR-DEX-0018](../contracts/dex.md#CTR-DEX-0018)).
**Status.** BUILT on branch `ua-mtx-fix2-dex`, UNAUDITED: `GovernanceBits.CLOSED_MARKETS`, `DEX_VALID`, `DexConfig.features`
and `lockedFeatures`, `SCaaSDex._closed()` in `_checkMarket` and `_exchangeIn`, `SCaaSDexCore._scaas`; tests
`test/v2/DexMarkets.t.sol`; the existing `MarketNotListed` / `TokenNotKnown` tests run on a closed DEX.
`governance_bits.json` row 29 and the node's venue (closed: `marketListed` / `tokenKnown`; open: any; the shape by the
factory's `versionOf`) on branch `ua-mtx-fix2-contracts` ([dex-venue.md](../node/dex-venue.md)).
**Why.** Owner: an open DEX by default; an operator who wants closed markets or listed-only targets makes that DEX itself.
**Cost if wrong.** On an open DEX no listing keeps a token out: the guards are conservation and, on the exchange path, the
recipient's delta (CTR-DEX-0021 Change of 2026-11-12), and on the book path the outcome rule (CTR-DEX-0016 Change of
2026-11-12). A wallet reads the DEX's `features()` to know which rule it runs.
**Source.** Owner 2026-11-12: use a CLOSE MARKETS bit, off by default; whoever wants a DEX with it on makes one; the exchange path the same, open to all; whoever wants the `setListedOnly` switch uses it. The owner confirmed the controller's reading of the exchange path, 2026-11-12: by bit 29, as the agent is doing. Controller calls (2026-11-12), on the normal feature-bit rules: the next
free bit (29); set and lockable only at creation (`DexConfig.features`, `lockedFeatures`; `LISTING` and `FEE_ROUTING` stay
always set), never enabled later (not in `ENABLEABLE`; the DEX has no `enableFeature`), cleared one-way by the admin's
`disableFeature(29)` unless locked; "the exchange path the same" read as: the exchange path's known-token check follows the
same bit, besides `listedOnly` defaulting to false (owner: yes since 2026-11-12, quoted above). The settle
fee-on-transfer-received gap with open markets (C6-4) stays open with the owner, as documented.
