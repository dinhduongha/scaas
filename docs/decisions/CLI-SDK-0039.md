### CLI-SDK-0039 — The Zether pool's calls: one entry point per operation, a scan that says nothing of the wallet, a prepare that binds what was confirmed
- old: — · status: current · owner: no · date: 2026-12-24 · normative: clients/scaas-sdk.md#CLI-SDK-0039 · superseded-by: —

**Rule.** (Summary; normative [scaas-sdk.md](../clients/scaas-sdk.md#CLI-SDK-0039).) One call per pool operation (ZAP-0077), whole-page scans at a final block with no request keyed by the wallet's notes (ZAP-0078), the payee and fee of a relayer-bound entry confirmed first and compared at the build, at `submit` and at each post; public events by ids alone.
**Status.** BUILT on branch `zether-pool-l4-build`; PLANNED: the custody confirmation, a hidden deposit's next attempt. UNAUDITED.
**Why.** A read or a post that depends on the wallet's notes links them; a payee or a fee swapped after the confirmation takes the user's money.
**Cost if wrong.** The pool's privacy is lost to a node or a gateway, or a payment goes to another payee.
**Source.** [ZAP-0077](../superpowers/specs/2026-11-30-zether-anonymity-sdk.md#ZAP-0077), [ZAP-0078](../superpowers/specs/2026-11-30-zether-anonymity-sdk.md#ZAP-0078); the L4 plan's Tasks 1 to 31.
