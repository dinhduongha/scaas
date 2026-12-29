### CLI-SDK-0018 — An operation ends only on a chain fact
- old: — · status: current · owner: no · date: 2026-11-17 · normative: clients/scaas-sdk.md#CLI-SDK-0018 · superseded-by: —

**Rule.** (Summary; normative [scaas-sdk.md](../clients/scaas-sdk.md#CLI-SDK-0018).) Terminal from a decisive read at the chain profile's final block only: `Landed` (the executed event of the digest per contract; a registry write's record present), `Consumed` (the lane nonce spent without that event), `Expired` (`validUntil` passed, nonce unspent); everything else `InFlight` with detail (the gateways' merged state, a failed or replaced self-relay transaction); wait, resend the same bytes, or cancel the lane's nonce; resumed after a restart.
**Status.** BUILT (plan T10, T11b; commits 523479bb7, 7c221e26f); PLANNED (F12): DEX order and cancel rows ending without their event. UNAUDITED.
**Why.** Follows CLI-RPC-0009 as revised after the `scaas-rpc` review: a merged node state is never terminal, and a relayed operation's terminal facts are its event, its nonce or its expiry (Fable F4: every gateway `dead` while one had broadcast, or a self-relay transaction out of gas, would otherwise be shown final and paid again).
**Cost if wrong.** A wallet tells its user a payment failed; the user pays again and both land.
**Source.** CLI-RPC-0009; [spec](../superpowers/specs/2026-11-17-scaas-sdk.md) §13.5.
