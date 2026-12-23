### CTR-AS-0019 — One token-wide PERCENT rate: an increase after the factory's notice period, a decrease at once, floor rounding
- old: — · status: current · owner: yes · date: 2026-11-06 · normative: contracts/asset-suite.md#CTR-AS-0019 · superseded-by: —

**Status.** BUILT on branch `ua-mtx-merge`, T39 `0d054f65` (bit 23, the rate and recipient, the router ops); UNAUDITED. Test `test/as/Tax.t.sol`.
**Why.** Owner O10: no tax classes, one rate; Q3 floor as `FeePolicy.compute`; Q4 a recipient change is immediate; Q9 the factory's `noticePeriod()`, shown as it is (0 possible on a test chain).
**Cost if wrong.** A holder raises the rate under payments in flight without notice, or rounding differs between the contract and the ERP.
**Source.** `superpowers/specs/2026-11-05-pay-meta-tax.md` §6.2, §12 PT-5 (owner O10, O16 on Q3, Q4, Q9, 2026-11-06).

Change (owner 2026-12-22; status: SPECIFIED, nothing built): **"no tax classes, one rate" stays for the public tax and
no longer covers the confidential tax.** A regulated confidential token holds a set of allowed tax classes under bit 23
(at most 16; each a mode and its bound words), and the class of a taxed confidential payment is named by its buyer in
its own signed words, from the seller's off-chain invoice; no seller's request reaches the chain (the tax spec's R29). This entry's notice rule applies per class: a tightening after the factory's
notice period, a relaxation at once; adding a class is at once, retiring one waits the notice period. The class of
each payment is public; hiding the rate is not needed. `setTaxRate`, `TaxRate` and `mtxPayWithTax` are unchanged, and
`taxRecipient ≠ 0 ⇔ feature 23` stays on every kind: the tax address is always set and then updated. Why: one token
must serve goods taxed at several rates. Accepted with R29: a buyer can name a lower class than the goods call for;
the class is public and the seller refuses delivery. Cost if wrong: a class change that binds payments in flight
without notice. Rule: [CTR-AS-0032](CTR-AS-0032.md); spec
[PTX-0006](../superpowers/specs/2026-12-22-pqz-taxed-payment.md#PTX-0006),
[PTX-0015](../superpowers/specs/2026-12-22-pqz-taxed-payment.md#PTX-0015).
