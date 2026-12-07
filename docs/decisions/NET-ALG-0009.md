### NET-ALG-0009 — Algorand: msig at most 3 members, bound by the argument limit
- old: — · status: current · owner: no · date: 2026-10-28 · normative: networks/algorand.md#NET-ALG-0009 · superseded-by: —

**Rule.** `MSIG_MAX_MEMBERS` = 3, measured with a realistic Chrome-shaped `clientDataJSON` (286 B): 3 passkey members
take 1,823 B of the 2,048 B of arguments, 4 take 2,316 B (controller ruling 2026-10-28, owner may override). Status:
BUILT (`9b41463e`).
**Why.** The binding limit is the app-call argument size, not budget; a 134 B `clientDataJSON` would fit 4, but real
browsers send more.
**Cost if wrong.** A 4-member passkey msig is unavailable on Algorand (TODO.md: revisit if the args limit rises).
**Source.** near-algorand Task 12 report (fix 2); `smartcontracts/algorand/runs/2026-10-28-algorand-account-fix2.txt`.
