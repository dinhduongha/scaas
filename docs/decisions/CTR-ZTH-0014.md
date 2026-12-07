### CTR-ZTH-0014 — Disclosure bundle stored; unsupported underlyings are WrappedLib's rule
- old: RS2-15, ZL:D6 · status: current · owner: yes · date: 2026-10-05 · normative: contracts/zether.md#CTR-ZTH-0014 · superseded-by: —

**Why.** The disclosure bundle is stored per transfer so the parties can prove amounts later (the multi-recipient entry points choose what is stored, [CTR-ZTH-0038](../contracts/zether.md#CTR-ZTH-0038)); the refusal of fee-on-transfer underlyings moved to the `WrappedLib` rule ([CTR-TOK-0011](../contracts/token-wrappers.md#CTR-TOK-0011)), because the confidential layer has no underlying of its own.
**Cost if wrong.** Without the bundle disclosures depend on off-chain archives; FoT underlyings break the reserve invariant.
**Source.** `history/specs/2026-10-03-zether-design.md:607`, `history/specs/2026-10-05-zether-limits.md:18`
