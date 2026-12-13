### NET-ALG-0018 — Algorand adapter: static checks before simulate
- old: — · status: current · owner: no · date: 2026-10-29 · normative: networks/algorand.md#NET-ALG-0018 · superseded-by: —

**Rule.** NEAR's Task 16 review lessons applied by parity (ruling, Task 17 pre-flight); first Task 17 fix: the passkey
origin grammar byte-identical with `account.py` (40 parity rows: NEAR's 31 + 9 Algorand edges, `gen_origin_vectors.py`;
run on the AVM in Task 20), `terms.payee` and a mandate pay's `op.to` held to the never-pay rule, 120 s margins on the
payment, target ops, mandate expiry, orders and legs. Status: BUILT (`b35de637`, `b872a831`).
**Why.** Each check closes a relayer-loss or grief path simulate alone would not.
**Cost if wrong.** An honest odd-shaped `clientDataJSON` is refused.
**Source.** near-algorand Task 17 report and review; `smartcontracts/algorand/runs/2026-10-29-algorand-origin-parity-localnet.txt`.
