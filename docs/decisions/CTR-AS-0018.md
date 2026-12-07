### CTR-AS-0018 — mtxPayWithTax on the regulated kinds, public balances only, split by the payer
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: contracts/asset-suite.md#CTR-AS-0018 · superseded-by: —

**Status.** BUILT on branch `ua-mtx-merge`, T40 `bc6592b1` (`mtxPayWithTax`, `payWithTax` on kinds 8–13), T41 `1fe4e145` (vectors, `clientkeys`, `ua-rs`), T42 `9e3cf553` (node), T43 `f2cc725d` (invariants J1–J5); UNAUDITED. Tests `test/as/Tax.t.sol`, `confidential/TaxConfidential.t.sol`, `invariant/PayTaxInvariants.t.sol`.
**Why.** Owner O6–O8, O13: a regulated token collects a tax on a payment; the payer signs the tax it pays (`UAPayWithTax`), the recipient is configured in the token, and the payer splits directly so a frozen payee cannot block the tax leg; a direct twin serves contract payers.
**Cost if wrong.** A tax the payer did not sign, a recipient the relayer chooses, or a tax leg on a confidential transfer that leaks its amount.
**Source.** `superpowers/specs/2026-11-05-pay-meta-tax.md` §5, §12 PT-4 (owner rulings O6–O8, O13, 2026-11-05; C6, C7).
