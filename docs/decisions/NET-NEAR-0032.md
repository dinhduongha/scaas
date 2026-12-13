### NET-NEAR-0032 — NEAR node: never pay a keyless SCaaS account, on every payee a job carries
- old: — · status: current · owner: no · date: 2026-10-29 · normative: networks/near.md#NET-NEAR-0032 · superseded-by: —

**Rule.** Final review ruling 3 (controller call 2026-10-29, owner may override; one rule with Algorand's adapter):
the node refuses a job when any payee it carries is a configured token, the router, its executor or the DEX — the job's
payment outside that payment's own open mode, a router target op's `to` on `mtx_pay` / `mtx_pay_meta` /
`mtx_transfer` / `mtx_execute_transfer` / `mtx_mandate_pay`, and the `terms.payee` of a wrapped or routed
`mtx_mandate_open`; a router job never targets `token.mtx_trade` (through the router its leg pays the executor by
construction, re-review N1). The token contract is not changed: it knows neither the router nor the executor (spec row 12, the
token refuses only itself), so the rule cannot be enforced there. Status: BUILT (`3ab2c3e3`).
**Why.** Funds paid to a keyless SCaaS account are stranded for good, and the executor's balance is public (any relay
forwards `ft_transfer` as its predecessor).
**Cost if wrong.** A client paying one of these accounts on purpose is refused (none should).
**Source.** near-algorand final review part 3 I1, part 1 m5; `smartcontracts/near/runs/2026-10-29-near-final-fix-node-red.txt`.
