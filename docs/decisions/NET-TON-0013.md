### NET-TON-0013 — No relayer fee; forward GRAM capped
- old: R10-11 · status: current · owner: no · date: 2026-10-07 · normative: networks/ton.md#NET-TON-0013 · superseded-by: —

**Rule.** No relayer fee on GRAM; the DEX ppm fee is signed in the order; gas GRAM is attached per message and the excess returns to the lane; forward GRAM is capped.
**Why.** New networks carry no relayer fee by design; the forward cap answers a critical review finding that uncapped forward GRAM could drain a lane (NET-TON-0014).
**Source.** [history/specs/2026-10-03-net-ton.md](../history/specs/2026-10-03-net-ton.md) line 34.

Change (2026-12-31, controller call after the review of `acbb3165f`, owner may override; owner: no; status: BUILT, UNAUDITED, branch `lane-metering`): the attached GRAM returns only from a SCaaS contract, which nothing checked: a job could name any contract that answers the getters and keeps the value. The lane now sends a plain job only to the jetton wallet that a registered master derives for the payer or to a registered Mandate (`TOKEN_NOT_SERVED`), and checks the delegate's signature on a `mandate_pay` (`BAD_SIGNATURE`).

Change (2026-12-31, controller call after the review of `200684b1f`, owner may override; owner: no; status: BUILT, UNAUDITED, branch `lane-metering`): (1) the wallet code that decides the address is read from the first endpoint only (ARCH-POS-0015): it is kept for the process, so a later endpoint's wrong answer would have ended every pay of that token as `TOKEN_NOT_SERVED` until a restart, or let a contract of the job's author pass. (2) An owner's `pay` or `revoke` on a registered Mandate is checked against the `ownerPubkey` of its `get_state`; it was refused, because the Mandate has no `get_owner_pubkey`.
