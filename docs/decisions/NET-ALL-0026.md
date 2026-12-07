### NET-ALL-0026 — Two signed kinds off EVM: MetaCall and MetaTransfer
- old: — · status: current · owner: yes · date: 2026-10-08 · normative: networks/README.md#NET-ALL-0026 · superseded-by: —

**Why.** SCaaS meta-transactions pay for any SCaaS function, not only transfers (owner, 2026-10-08); the non-EVM families mirror the EVM split into a generic `MetaCall` (function + hash of its arguments) and a typed `MetaTransfer` (`entry_ref` 0 = transfer, else payment) on one lane space per contract, with no fee field off EVM.
**Cost if wrong.** A closed op byte keeps every new gasless function (and every third-party contract) out of reach, and families drift from the EVM model.
**Source.** `history/specs/2026-10-08-nonevm-metacall-design.md` §1, §3 NM-1, §6 Q4.
Change (2026-11-10, the `ua*` / `mtx*` merge, [CTR-MTX-0030](../contracts/metatx.md#CTR-MTX-0030), spec row R30; status: SPECIFIED, text only, no non-EVM code moves in this round): the non-EVM `MetaTransfer` is each family's own struct and stays; it carries the fields of the EVM `UAMetaTransfer` ([CTR-MTX-0023](../contracts/metatx.md#CTR-MTX-0023)), its `from` the family's native account in its own form; a derived subject signs the family's UA form.
