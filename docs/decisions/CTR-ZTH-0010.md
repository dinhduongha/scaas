### CTR-ZTH-0010 — Underlying must be an ERC-20 in v1
- old: RS2-11 · status: superseded · owner: no · date: 2026-10-03 · normative: — · superseded-by: CTR-ZTH-0044

**What it said.** The underlying must be an ERC-20 in v1 (no native coin, no self-minted confidential supply); replaced by the confidential layer, which keeps no underlying of its own and reuses `WrappedLib`, so a native leg is allowed (CTR-TOK-0026).
**Source.** `history/specs/2026-10-03-zether-design.md:600`
