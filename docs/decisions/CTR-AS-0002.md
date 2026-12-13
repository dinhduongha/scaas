### CTR-AS-0002 — Regulated module is a third creation-time exception
- old: R201 · status: current · owner: yes · date: 2026-10-06 · normative: contracts/asset-suite.md#CTR-AS-0002 · superseded-by: —

**Why.** The regulated controls (flags 5–8 of CTR-TOK-0022) are a third creation-time exception, visible before anyone acquires the token.
**Cost if wrong.** Adding it later would break the provenance promise.
**Source.** `history/specs/2026-10-06-asset-suite-design.md:80`
Change (2026-11-04, governance T17; owner rulings CTR-GOV-0008, -0018): the disclosure lists `DENYLIST` beside `ALLOWLIST`, and bit 21 `MODERATE` joins it and `termsHash` when built. Status: SPECIFIED.
Change (owner 2026-11-10, group 3s, [CTR-GOV-0024](CTR-GOV-0024.md); status: BUILT (ua-mtx-3s)): the regulated powers stay creation-time and visible, except that bits 8, 9 and 28 may be added later by the admin unless locked off at creation; `termsHash` is required while one of them can still be added.
