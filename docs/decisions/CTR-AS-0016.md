### CTR-AS-0016 — ELIGIBLE_CONTRACT only on pass-through contracts
- old: R217 · status: current · owner: no · date: 2026-10-06 · normative: contracts/asset-suite.md#CTR-AS-0016 · superseded-by: —

**Why.** `ELIGIBLE_CONTRACT` is granted only to pass-through contracts, so allowlisting a contract cannot launder transfers to ineligible holders.
**Cost if wrong.** Eligible contracts that hold and release value would bypass the receiver check.
**Source.** `history/specs/2026-10-06-asset-suite-design.md:193`
Change (2026-11-04, governance T17; owner ruling CTR-GOV-0018): `ELIGIBLE_CONTRACT` satisfies any `requiredFlags`, never `deniedFlags`. Status: SPECIFIED.
Change (owner 2026-11-06): the `ELIGIBLE_CONTRACT` rows of a DEX venue and its `DexPuller` are an operator step of the registry admin (a contract or an `msig`): `attest([venue, venue.puller()], [8, 8], [2^64−1, 2^64−1])` after `createDex`; the deploy script does not send them (old: regulated-kinds spec §6.1, "the admin attests `SCaaSDex` and `DexPuller` … before an `ALLOWLIST` token trades", read as part of the deploy). The node never assumes them: the venue alerts `VENUE_NOT_ELIGIBLE` at load and refuses orders on such a leg by that name. Status: BUILT (node, ua-mtx-merge T35; [ops.md](../node/ops.md#regulated-legs)).
Change (2026-11-11, controller call under the owner's leave of 2026-11-10, quoted in [CTR-GOV-0024](CTR-GOV-0024.md)'s Source; group 3s, after Fable's review; status: BUILT (ua-mtx-3s)): `ELIGIBLE_CONTRACT` is read by bit 28 `KYC` (the registry check), not by bits 8 and 9; the lists held in the token have no such flag: a contract is listed like any account.
