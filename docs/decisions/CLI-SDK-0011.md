### CLI-SDK-0011 — The SDK is async on tokio and reports by subscription
- old: — · status: current · owner: no · date: 2026-11-17 · normative: clients/scaas-sdk.md#CLI-SDK-0011 · superseded-by: —

**Rule.** (Summary; normative [scaas-sdk.md](../clients/scaas-sdk.md#CLI-SDK-0011).) `async` API; the app's runtime adopted or one started for a binding; every exported async call run on that runtime; heavy work bounded off the async workers; dropped calls defined per class; bounded per-subscriber queues with `Lagged`; bounded watching; no event callback across a binding; `SecureStore` and `Authenticator` the only app-implemented interfaces, with an unexpected-callback error.
**Status.** BUILT (plan T1, T14; commits 95b8646e6, 36621b5e5). UNAUDITED.
**Why.** `scaas-rpc`'s transport and the Matrix stack run on tokio; a generator that polls a future from a foreign executor enters no reactor (Fable F10); a pull queue works over every generator, a callback per event does not.
**Cost if wrong.** A panic for want of a reactor, two runtimes in one app, or a UI thread blocked by a slow subscriber.
**Source.** [spec](../superpowers/specs/2026-11-17-scaas-sdk.md) §14.

Change (owner 2026-11-17, on the `scaas-tui` review's D9 (e); owner: yes; status: SPECIFIED): the event `StateChanged { rev }` when another process changed `sdk.state` (a cheap read of the item's `rev` on each watch poll, at once where the `SecureStore` reports changes), and `Sdk::state_rev()` on demand.
