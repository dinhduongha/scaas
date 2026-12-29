<a id="CLI-UAL-0057"></a>
### CLI-UAL-0057 — Controller decisions of the second sync with `ua-mtx-merge` (T20b, 2026-11-08)
- old: — · status: current · owner: no · date: 2026-11-08 · normative: decisions/CLI-UAL-0057.md#CLI-UAL-0057 · superseded-by: —

**Rule.** The owner may override any. At the merge of `ua-mtx-merge` `4f6d8605` (the factory index and chain-neutral group, nothing
of 3f) into `ua-rs-sign`, and the size ratchet of the first sync:
- **Size baseline:** the five x86-64 cdylib rows grown past the 1 % tolerance and the Android no-default row that shrank moved
  old → new by hand (`fc8ad35b`, the reason the merged code); `ua-sizes` rc 0 after. BUILT.
- **The factory record (T15m2):** `pqz-read` and `zether-read-balance` read the factory index's `_rec[token]` (slot 8, word 2:
  `contractClass` TOKEN, `kind` among the reader's kinds, from the low end) at the slot and packing of ua-mtx-merge's pin
  `test/zether/ZetherStateVectors.t.sol`; their `anvil` fixtures write that layout from the pin; the old one-word `_info` is
  refused. `zether-read-balance`'s registry slots are held to `UAStore.Layout`'s pin as `pqz-read`'s are. BUILT.
- **The factory ABI and index views** (chain-neutral spec §6.3): no `ua-*` binding carries the factory ABI, and the reading layers
  read the factory's storage words (CLI-UAL-0034), not its views, so nothing changes there. `ua-rs` gains the CREATE3 predictor (`factory::create3_address`,
  `create3_kat.json`), what a signer shows before a router create op; no ABI export or binding yet. BUILT.
- **The router's create rows** `UACreateToken`, `UACreateDex`, `UACreateInstance` are in `ua-rs`'s op table (83 rows). BUILT.
- **`uaEnvelope` on the Zether facade:** the merged entries' generic `mtxExecute(UAMetaTransaction, UASig)` needs its binding and
  digest, so the facade passes zether-prover's keyless `uaEnvelope` with `envelope`'s fields. BUILT.
- **Not built:** the clone's `ChainEnv` layout has no reader here: binding `--registry` to the token's env `registry` (the stated
  residual of both reference layers) is a question for the controller, not done.
**Source.** [plan](../superpowers/plans/2026-11-05-ua-rs-sign.md) T20b; `smartcontracts/evm/runs/2026-11-08-ua-rs-sign-t20b2-summary.txt`.
