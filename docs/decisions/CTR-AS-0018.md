### CTR-AS-0018 — mtxPayWithTax on the regulated kinds, public balances only, split by the payer
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: contracts/asset-suite.md#CTR-AS-0018 · superseded-by: —

**Status.** BUILT on branch `ua-mtx-merge`, T40 `bc6592b1` (`mtxPayWithTax`, `payWithTax` on kinds 8–13), T41 `1fe4e145` (vectors, `clientkeys`, `ua-rs`), T42 `9e3cf553` (node), T43 `f2cc725d` (invariants J1–J5); UNAUDITED. Tests `test/as/Tax.t.sol`, `confidential/TaxConfidential.t.sol`, `invariant/PayTaxInvariants.t.sol`.
**Why.** Owner O6–O8, O13: a regulated token collects a tax on a payment; the payer signs the tax it pays (`UAPayWithTax`), the recipient is configured in the token, and the payer splits directly so a frozen payee cannot block the tax leg; a direct twin serves contract payers.
**Cost if wrong.** A tax the payer did not sign, a recipient the relayer chooses, or a tax leg on a confidential transfer that leaks its amount.
**Source.** `superpowers/specs/2026-11-05-pay-meta-tax.md` §5, §12 PT-4 (owner rulings O6–O8, O13, 2026-11-05; C6, C7).

Change (owner 2026-12-22; status: SPECIFIED, nothing built): **ruling O8 is replaced, on one condition: a hidden
transaction pays its tax hidden.** Old: "no confidential site has a tax leg (O8)". New: a confidential payment carries
tax only as a tax ciphertext proven in its own relation (PQZ: `R_TX_TAX` from a confidential balance, `R_NOTE_OUT_TAX`
from the pool; Zether: its two counterparts, named by its own spec), to the tax account the token gives for the payee.
No confidential site has a public tax leg; `mtxPayWithTax` and `payWithTax` stay on public balances, unchanged, with
their rate on the gross, where the confidential rule takes it on the net. Why: a public tax leg on a hidden payment
would publish the amount; a proven hidden leg does not. Cost if wrong: an unproven or public tax leg on a confidential
payment. Rule: [CTR-PQZ-0056](CTR-PQZ-0056.md), [CTR-AS-0032](CTR-AS-0032.md); spec [PTX-0002](../superpowers/specs/2026-12-22-pqz-taxed-payment.md#PTX-0002).

Change (owner 2026-12-22; status: SPECIFIED, nothing built): **Zether's two relations are named.** The Change above
left them to Zether's spec: `Z_TX_TAX` from a confidential balance
([CTR-ZTH-0054](CTR-ZTH-0054.md), [spec](../superpowers/specs/2026-12-22-zether-taxed-payment.md)) and
`Z_POOL_OUT_TAX` from the pool
([CTR-ZTH-0055](CTR-ZTH-0055.md), [spec](../superpowers/specs/2026-12-22-zether-pool-taxed-payment.md)). Nothing else of the Change moves.
