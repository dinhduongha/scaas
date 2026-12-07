### NET-NEAR-0027 — NEAR adapter: gas pinned per job from the contracts' figures
- old: — · status: current · owner: no · date: 2026-10-29 · normative: networks/near.md#NET-NEAR-0027 · superseded-by: —

**Rule.** Node pins (Tgas): `GAS_JOB_BASE` 21 (+ 21 per passkey, + 1 per key), `ROUTER_FIXED_GAS` 102, `DEX_LEG_GAS` 17,
`GAS_RELAY_TIMEOUT` 74, `MAX_WRAPPER_PASSKEYS` 13 (294 prepaid); contract static gas = measured maximum × 1.5, tests
fail above pin / 1.2 (spec §3.8 gas sizing, controller call). The relayer's RPC needs `max_gas_burnt_view` ≥ 300 Tgas
(a stated requirement: the RPC cannot report it). Status: BUILT (`8c58cf8a`). Supersedes NET-NEAR-0083.
**Why.** NEAR has no gas estimate RPC; unused prepaid gas is refunded, so a pin only has to be large enough.
**Cost if wrong.** A pin below a real cost makes a job revert at the relayer's cost; the e2e asserts burnt < prepaid
per job kind.
**Source.** near-algorand Task 19 report (fix 1, fix 3 pins table); `smartcontracts/near/runs/2026-10-28-near-e2e.txt`.
