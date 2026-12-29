<a id="ARCH-POS-0041"></a>
### ARCH-POS-0041 — Large generated pin and vector files split by their unit: the measured contract, the source directory, the case
- old: — · status: current · owner: yes · date: 2026-12-06 · normative: decisions/ARCH-POS-0041.md#ARCH-POS-0041 · superseded-by: —

**Rule.** A generated pin or vector file is split into one file per unit:
- forge's SDK gas pins: per **measured contract**, in `smartcontracts/evm/test/vectors/sdk_gas/<Contract>.json`. A key's
  contract is given by one rule table, `test/vectors/sdk_gas_map.json` (the longest prefix the key starts with). A key no
  prefix matches is refused.
- the SDK's reference gas table: split the same way.
- the size baseline: per contract source directory.
- the selector audit: per contract.
- PqChat's tree secrets: shared fixtures plus one file per scenario and per lie.

A writer writes only the keys it measured, into their unit's file: read-modify-write of that file, never other keys.
Every reader loads the files in a fixed order. The split moves no value: the union of the files equals the old file, and
a check proves it. A CI check refuses a key in two files, a key outside its unit's file, and a key no test writes.

**Status.**
- BUILT for the SDK gas pins, branch `sdk-gas-split`; UNAUDITED tooling.
  - `script/sdk_gas.py` holds the rule (`check`; `check --seen` over a run with `SDK_GAS_SEEN=true`).
  - CI's contract-evm-pins job runs it.
  - A counted row's line key (`_bothN`, `_twiceN`) pins its own `_regular` / `_state`: each part fitted over the
    points' pinned parts, as the total is. This replaced 46 stale single-point parts that the SDK's regular-gas line
    took as its count-0 point.
- BUILT for the SDK's reference table, `clients/scaas-sdk/gas/reference/`: `table.json` (the header) and one file per
  measured contract by the same rule table (a base row keyed `<kind>_<entry>`, a verify row `verify_0x<signer>`, the
  transaction's own row in `Transaction.json`). `generate.py` writes and checks every file; the SDK merges them in
  file-name order (`reference_file()`). A row's `source` keeps its text across the split: `…/sdk_gas.json#<key>` names the table made of
  `sdk_gas/`, the key's file given by `sdk_gas_map.json`.
- BUILT for the size baseline, `smartcontracts/evm/size-baseline/<dir>.json`: one file per source directory of `src/`,
  each with its rows and their `_forms`, and `_comment.json` for the history. The directory is flat: a nested source
  directory's file is named with `/` → `-` (`src/ua/verifiers` → `ua-verifiers.json`), and a directory or an entry
  that is not `*.json` inside the baseline is refused. `scripts/size_gate.py` is the one checked loader
  (`load_baseline`: those two refusals and a row in two files); the gate, its ratchet unchanged, also refuses a row
  outside its contract's directory's file. `script/pqz/e2e.py` reads through that loader. `script/SizeBaseline.sol`
  (`sizeBaseline`, `sizeBaselineRow`), the forge reader, looks a row up by its key across the top-level files.
- BUILT for the selector audit, `smartcontracts/evm/test/vectors/selector_audit/<Contract>.json`: one file per audited
  contract, holding one key (its name), and `_note.json`. `SelectorAudit.t.sol` reads each contract's file and refuses a
  file whose key is not its name or not an audited contract, and a file count other than the audit's; the node
  (`guard.rs`) and `ua-rs` (`tests/entries.rs`) merge the directory.
- BUILT for the tree secrets, `smartcontracts/vectors/pqchat/tree-secrets/`: `fixtures.json` (the table's other eleven
  keys), `scenarios/NN-<slug>.json` and `lies/NNN-<slug>.json`, one row each, unchanged, NN its index in the table's
  order. The slug is one function (ASCII letters lower-cased, digits kept, every other run of bytes one `-`, none at
  either end), `clients/clientkeys/scripts/tree-secrets-files.mjs`; the writer refuses two rows of a part with one
  slug. Every reader (that module, `clients/ua-rs/tests/support/tree_secrets.rs` included by the Rust readers,
  `PqChatTreeCommit.t.sol`) reads the files in number order and refuses a file whose name is not its index and its
  row's slug: a gap, a duplicate number, a renamed row. A new row takes the next number; a renumbering is its own
  commit. The `rnd("tree-secrets/…")` seed labels are inputs, not paths, and stay.

**Why.** The single files grew past review size (`sdk_gas.json` 5,461 keys). Parallel writers of one file lost keys.

**Cost if wrong.** A key in the wrong file, or in no test's set, is a pin nobody checks: the check refuses both.

**Source.** Owner ruling of 2026-12-06, relayed by the coordinator: split the SDK gas pins by measured contract, and the
generated vectors in the same way.
