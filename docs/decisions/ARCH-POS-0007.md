<a id="ARCH-POS-0007"></a>
### ARCH-POS-0007 — Register policy: open entries, defaults, superseded owner rulings
- old: reorg:Q2, reorg:Q10, reorg:Q13, reorg:Q14 · status: current · owner: yes · date: 2026-10-07 · normative: decisions/ARCH-POS-0007.md#ARCH-POS-0007 · superseded-by: —

**Rule.** Ids are `<AREA>-<TOPIC>-<NN>`; `01`–`79` are current or open, `80`–`99` superseded, withdrawn or unused.
Ids are never renumbered or reused; a clarification keeps its id, a reversal creates a new id and the old one becomes
`superseded`. Status `open` means an owner question whose stated default is already applied in the normative text.
Interpretations awaiting confirmation keep their stated defaults as `open` entries. Requirements of the original
requirements note that no design ever ruled on are recorded as `open` entries, `PLANNED` where a seam exists. Earlier
owner decisions that a later ruling replaced are recorded as `superseded` owner rulings, not re-opened; unruled items
of the earlier decision log are `open` entries.
**Why.** Nothing the owner asked for or decided may disappear silently, and nothing may be decided silently either: an
`open` entry makes the default visible and keeps it reversible.
**Cost if wrong.** An `open` default that the owner later reverses needs a new id and a doc change; the alias index
keeps the old reference resolvable.
**Source.** [history/plans/2026-10-07-docs-reorg.md](../history/plans/2026-10-07-docs-reorg.md) §3.1, §8 (Q2, Q10, Q13, Q14).
