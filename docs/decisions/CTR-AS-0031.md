### CTR-AS-0031 — The allow list and the deny list held in the token
- old: — · status: current · owner: no · date: 2026-11-11 · normative: contracts/asset-suite.md#CTR-AS-0031 · superseded-by: —

**Status.** BUILT on branch `ua-mtx-3s` (group 3s T3–T7); UNAUDITED. Tests `test/as/Lists.t.sol`, `ListGovernance.t.sol`, `ListRouter.t.sol`, the confidential list suites, invariants I14, I15.
**Why.** [CTR-GOV-0024](CTR-GOV-0024.md) allocates the bits and rules their governance; this holds the mechanics (storage, `L`, the paths, the ops, the holders) beside the other regulated rules.
**Cost if wrong.** A path that skips `L` lets a denied or unlisted account move the public balance; a path that adds it (a forced transfer's subject, the unwrap recipient, a shielded leg) blocks the remedy or leaks a confidential party.
**Source.** `superpowers/specs/2026-11-10-token-lists.md` §4, §6 (controller calls under the owner's leave of 2026-11-10).
