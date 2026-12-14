### NODE-GW-0010 — One gateway route takes the standalone registry writes of a registered UA
- old: — · status: current · owner: no · date: 2026-12-14 · normative: node/gateway.md#NODE-GW-0010 · superseded-by: —

**Rule.** (Summary; normative [gateway.md](../node/gateway.md#NODE-GW-0010).) `POST /v1/ua/write {chain, entry, args}` takes
the registry writes of NODE-GW-0003 that are no registration (`setKemKey`, `storePqzPop`, `setPqzKey`, `acceptMembership`,
`updateMsig`, `setPaymentKemKey`, `setPaymentRequest`) with the entry's named fields; the node builds the calldata and
queues the `call` job, the registry checks the signature; the allow-list equals the registry's non-registration
selectors both ways; a registration entry and any other entry are refused by name.
**Status.** SPECIFIED, not built.
**Why.** `POST /v1/ua/register` takes an unregistered UA only and the job API is server-side, so a registered UA without a
native payer could not publish a payment KEM version or a payment request (the pool designs' Codex full read of
2026-12-14, B-22).
**Cost if wrong.** A wallet without a native payer cannot receive privately; or a door that relays a registry entry the
contract's list does not hold.
**Source.** Controller call 303 of the PQZ anonymity spec's §17 (2026-12-14, under the owner's delegation of that day); the
owner may override.
