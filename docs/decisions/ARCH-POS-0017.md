<a id="ARCH-POS-0017"></a>
### ARCH-POS-0017 — Business identifiers in clear on chain: not recommended, never refused; wallets warn
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: decisions/ARCH-POS-0017.md#ARCH-POS-0017 · superseded-by: —

**Rule.** A business document number, tax id or party name in clear on chain (a non-empty `PayMeta.payNo`, a schema 1 or 2 body) is **not recommended and never refused** by the contracts; a payer may put it in the payment metadata ([CTR-MTX-0026](../contracts/metatx.md#CTR-MTX-0026)). Wallets warn before signing such a payment, once per payee per session, show the decoded fields beside the typed data and recommend schema 4 (encrypted). Three separate privacy properties hold: an unpublished random-salted preimage resists document-number guessing (only until it is paid through a pay entry, which publishes it); a clear `payNo` or body is publicly searchable forever; repeated `entryRef` values are linkable whatever the salt. The transaction carries `from` and `to` in clear.
**Status.** BUILT: the contracts refuse no metadata (T37 `3740b85e`); `clientkeys` `payMetaWarning` (`clients/clientkeys/test/paymeta.test.js`). The other signers' warnings follow their own rounds.
**Why.** Owner O5: invoice numbers on chain are a warning, not a ban; a ban the contract cannot enforce on free bytes would only push the data elsewhere.
**Cost if wrong.** A payer publishes personal or business data forever without being told; or a protocol ban blocks a legitimate reconciliation need.
**Source.** `superpowers/specs/2026-11-05-pay-meta-tax.md` §3.3, §9, §12 PT-7 (owner O5, 2026-11-05; controller call C4). The spec proposed the id ARCH-POS-0013, taken by the decryption-oracle rule; this entry takes the next free id.

Change (owner 2026-12-22; status: SPECIFIED, nothing built): **on a confidential payment the payment reference is
hidden as the amount is.** The taxed confidential entries (PQZ `R_TX_TAX`, `R_NOTE_OUT_TAX`; Zether's counterparts) take
no clear `PayMeta`: only its commitment `payId`, optional, and an optional envelope encrypted to the payee's payment KEM
record. A clear `payNo` or a schema 1 or 2 body cannot be given there, then or later: the entries have no such
parameter, and the statement word binds the call. "Never refused" stands for the public pay entries. A repeated
`payId` stays linkable whatever its salt. Spec: [PTX-0010](../superpowers/specs/2026-12-22-pqz-taxed-payment.md#PTX-0010), [PTX-0011](../superpowers/specs/2026-12-22-pqz-taxed-payment.md#PTX-0011).
