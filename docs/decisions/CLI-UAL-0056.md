<a id="CLI-UAL-0056"></a>
### CLI-UAL-0056 — Controller decisions of the first sync with `ua-mtx-merge` (T20b, 2026-11-08)
- old: — · status: current · owner: no · date: 2026-11-08 · normative: decisions/CLI-UAL-0056.md#CLI-UAL-0056 · superseded-by: —

**Rule.** The owner may override any. At the merge of `ua-mtx-merge` `aa898cf6` into `ua-rs-sign` (a merge commit, plan T20b):
- **ua-c statuses:** group 3g's `SCAAS_UA_ERR_PQZ_KEY_VERSION` is 41 and `SCAAS_UA_ERR_KEY_IN_USE` 42 everywhere (header, `lib.rs`, the
  bindings' tests); `ua-mtx-merge`'s ABI-5 copy numbered them 21 / 22, which ABI 6 gives to `SealOpen` / `SealVersion`. BUILT.
- **Rule ids:** this branch's CLI-SGN-0043 (the KEM key) stays; 3g's planned client rule takes the next free id after CLI-SGN-0047 (spec 3g C9 and §12, plan T57).
  CLI-SGN-0047 takes 3g's rotation rule (its Change line).
- **The merged-entry typed rows** (`typed/typed_ops.json` 112 → 80 structs, T15o's deferred item 4): `ua-rs`'s op table, its signing
  policy and the `sign.json` generator follow them. A payment, a receiver fee, a SCaaS sell token's order, a wrap order and their
  cancels are the `UA` structs between 32-byte ids; `PayMeta` is v2 (`{salt, payNo, schema, body}`, the body read strictly as
  clientkeys `decodeMetaBody`); the PQZ debits name `keyVersion`, `UAPrepareAcc` too; the PQZ `UARollOver` is its own row
  (`UAPqzRollOver`): a primary type signed as two structs is built only with a domain, and `checkOp` builds the op it was asked for,
  never another struct of its primary type. BUILT (T20b commit).
- **Registry slots from the layout pin:** `pqz-read`'s registry slots (2, 4, 5, 17) and its `anvil` fixture read
  `smartcontracts/evm/test/ua/UAStoreLayout.t.sol` (the probe's slot comments, the packing of the two words decoded), no longer a
  hand copy. BUILT.
- **Not in this sync:** the factory index's record (T67's `Rec` at slot 8 replaces `_info`) and `uaEnvelope` on the Zether
  facade came with the second sync (CLI-UAL-0057).
**Source.** [plan](../superpowers/plans/2026-11-05-ua-rs-sign.md) T15o, T20b; `smartcontracts/evm/runs/2026-11-08-ua-rs-sign-t20b1-summary.txt`.
