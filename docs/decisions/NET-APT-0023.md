### NET-APT-0023 — Dispatchable assets refused on unopened path
- old: RS11-23 · status: current · owner: no · date: 2026-10-07 · normative: networks/aptos.md#NET-APT-0023 · superseded-by: —

**Rule.** Dispatchable assets are refused on the not-yet-opened path.
**Why.** The not-yet-opened path runs the `pay_check` view, which checks the balance but does not run the transfer, so a hook that aborts or burns gas shows up only on chain, at the gas cap.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 700.
