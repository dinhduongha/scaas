### CTR-ACC-0007 — Signed mandate revocation bound to epoch
- old: CR-ADW-1 · status: current · owner: yes · date: 2026-10-08 · normative: contracts/mandates.md#CTR-ACC-0007 · superseded-by: —

**Why.** A signed revocation (`mtxRevoke`, renamed from `revokeWithSig`) bound to an epoch revokes every outstanding mandate signature at once and works gaslessly.
**Cost if wrong.** Without the epoch a revoked delegate could replay an older mandate.
**Source.** `history/specs/2026-10-03-blockchain-payments-addendum-wallets.md:296`; `history/specs/2026-10-07-metatx-generic.md` §3 MG-3.
Change (2026-10-08): the epoch travels in the revoke data, `revoke(token, epoch)`, on the lane `keccak256("scaas.mandate.revoke" ‖ token ‖ epoch)`. Source add: `history/specs/2026-10-08-metatx-generic-call-design.md` §3 GC-6.
Change (2026-10-30, owner ruling; branch `ua-soroban` T6b): the rule now also covers the Soroban mandate (one rule on every family): `epoch(token)`, +1 on every `mtx_set_mandate` and revoke, signed in the delegate's `mtx_revoke` and `mtx_mandate_pay` (`StaleEpoch = 13`), and the owner may pass any epoch to `mtx_revoke` (unchecked, as the EVM owner revoke has no epoch). NEAR, Algorand, Cosmos and Solana follow in their own family rounds. Details: NET-SOR-0021.
Change (2026-11-02, typed-signing CD; controller call; status: documented; built in typed-signing C5; the `main` merge commit is added when it lands): the named `mtxPayUnderMandate(Envelope, …)` and `mtxDelegateRevoke(Envelope, …)` stay bound to the mandate epoch (`test_mandateEpochBound`) and run on `mandatePayLane(entryRef)` / `mandateRevokeLane(token, epoch)` at nonce 0 (node and clients; the node refuses any other lane, `MANDATE_LANE`). The flat `mtxPayUnderMandate(token, …)` and `mtxRevoke` stay (owner 2026-11-01).
