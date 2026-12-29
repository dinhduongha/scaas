<a id="ARCH-POS-0001"></a>
### ARCH-POS-0001 — Source precedence: owner rulings first
- old: owner:2026-10-06:precedence · status: current · owner: yes · date: 2026-10-07 · normative: decisions/ARCH-POS-0001.md#ARCH-POS-0001 · superseded-by: —

**Rule.** When two sources disagree, the higher one wins: (1) owner rulings, i.e. entries of this register with
`owner: yes`; (2) the component docs under `node/`, `contracts/`, `networks/`, `clients/` and `integration.md`, each
for its own subject; (3) code, but only for pinned byte formats (typehashes, KAT and conformance vectors); (4)
`history/`; (5) `research/`, which is background only. [architecture.md](../architecture.md)
and [README.md](../README.md) are not normative. A difference between code and an owner ruling is a bug in the code, not
in the ruling.
**Why.** The earlier system specification ranked itself above the component specs while restating them, and the
copies drifted; the specs disagreed with each other in several places. One register of rulings plus one normative home
per rule removes the second copy. Owner rulings override code that has not caught up, so a ruling is never "undone" by
an implementation shortcut.
**Cost if wrong.** A reader who trusts the overview instead of the component doc applies a stale rule; the checker
keeps ids out of the overview so there is nothing to trust there.
**Source.** [history/SCaaS-2026-10-07.md](../history/SCaaS-2026-10-07.md) line 33; [history/plans/2026-10-07-docs-reorg.md](../history/plans/2026-10-07-docs-reorg.md) §4 K14.
