### CTR-ZTH-0025 — Public schnorrSign export takes no nonce k
- old: RS2-26 · status: current · owner: no · date: 2026-10-07 · normative: contracts/zether.md#CTR-ZTH-0025 · superseded-by: —

**Why.** The public `schnorrSign` export takes no nonce `k`, so callers cannot reuse nonces.
**Cost if wrong.** A caller-supplied nonce reused twice leaks the key.
**Source.** `history/specs/2026-10-03-zether-design.md:678`
