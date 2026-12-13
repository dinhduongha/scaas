<a id="ARCH-POS-0042"></a>
### ARCH-POS-0042 — Rule indexes by domain and layer; the specs README's layer table points to them
- old: — · status: open · owner: no · date: 2026-12-09 · normative: decisions/ARCH-POS-0042.md#ARCH-POS-0042 · superseded-by: —

**Proposed rule (on hold).** The built system is indexed by **domain × layer**. A domain is one area of the product with its own stack:
the shared base (the UA registry and its kinds, meta-transactions, governance, the factory and catalogue, the chain
word, the signers and `clientkeys`, the SDK base, `scaas-rpc`, chain profiles, the CLI base, the node, the verifier service,
vectors and gas rows), plain tokens, regulated tokens, PQZ tokens, Zether tokens, the DEX, PqChat, PqVault, the PQZ
pool and the Zether pool. Each cell (domain, layer) has an index page in the form of the core L0 index
(`superpowers/specs/2026-12-02-core-l0.md`): for each rule, its id and source anchor, status, code, pins and reviews,
and an "Open items" section. Small cells of one domain may share a file. A domain index names the cells of other
domains it relies on in a "Depends on" table.
- **The entry point stays the layer table** of `superpowers/specs/README.md`: layers L0 to L7, then the node and the
  verifier service as side services ([ARCH-POS-0039](ARCH-POS-0039.md)), then the cross-layer rows. Each layer has one
  row per domain present at that layer, pointing to that cell's index, with a one-word status (Built, Partly built,
  Not built). Review details live in the cell's index, not in the table.
- **Existing indexes keep their files.** `core-l0`, `core-l1` and `core-l2` are the cells of the PQZ-token and
  Zether-token domains at L0, L1 and L2; only their titles and scope lines change.
- **Existing design specs are history, never the rule** (as the core indexes already state). They are not rewritten.
  A cell's index points to rule ids in the component docs (`docs/contracts/`, `clients/`, `node/`, `networks/`) and in
  `docs/decisions/`; the layer table's spec link names the design's origin only. Writing a cell reads each design spec
  of that cell once and lists in its "Open items": a rule that lives only in a spec and has no component-doc anchor,
  and a status in a spec that disagrees with the code.
- **The pools' per-layer specs** define their rules (PQP, ZAP) until the build moves them into component docs; a pool
  cell points to its spec until then.
- **The AI audit follows the cells.** Audit units ([ARCH-POS-0014](ARCH-POS-0014.md)) stay cut by code;
  `docs/audit/INDEX.md` names the cells each unit covers, and a unit's prompt points to those cells' indexes. The
  coverage step before a round requires at least one unit for every cell; a cell with none goes to the owner first.
- Who writes the indexes: Fable ([ARCH-POS-0036](ARCH-POS-0036.md)).

**Status.** Open: a proposal discussed with the owner on 2026-12-09; the owner put it on hold and has not decided. Nothing
follows from it until the owner rules.
