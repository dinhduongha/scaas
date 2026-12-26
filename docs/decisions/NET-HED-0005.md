### NET-HED-0005 — Hedera status code to outcome class table
- old: R6-7 · status: current · owner: no · date: 2026-10-07 · normative: networks/hedera.md#NET-HED-0005 · superseded-by: —

**Rule.** Each Hedera status code maps to one outcome class; a billed failure is never requeued without limit
**Why.** The adapter sent every known code except `CONTRACT_REVERT_EXECUTED` back to `queued`, including codes billed after consensus, with no attempt cap; a contract wallet whose `isValidSignature` burns almost no gas under estimation and the full cap at consensus then loops until `validUntil`.
**Cost if wrong.** Each loop the lane pays at least 80% of the estimated gas, again and again, for one payment that never lands.
**Source.** [history/specs/2026-10-03-net-hedera.md](../history/specs/2026-10-03-net-hedera.md) line 162.
Change (2026-12-03, owner: yes; status: SPECIFIED): an outcome in which the nonce was spent before the lane's transaction counts nothing on the subject ([NODE-LANE-0015](../node/submit-lanes.md#NODE-LANE-0015)'s Change of this date); a failure whose nonce did not move counts as before.
Change (2026-12-26, controller call after the second review of branch `node-generic-lane`; owner: no, the owner may override; status: BUILT on branch `node-sui-epoch`, UNAUDITED): the relay's three names for an outcome it does not know (code `-32010`, code `-32603`, a message with `Consensus node error`) are no precheck refusal: the same bytes are sent again, and the job is not put back as refused.
