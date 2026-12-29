### CTR-UA-0020 — Optional VC layer; on-chain anchor deferred
- old: R310 · status: current · owner: yes · date: 2026-10-07 · normative: contracts/accounts.md#CTR-UA-0020 · superseded-by: —

**Why.** The credential layer is optional; contracts consume only `ComplianceRegistry` flags. The on-chain anchor is deferred because nothing reads it and it would leak metadata.
**Cost if wrong.** No public holder/issuer co-statement in v1; the evidence bundle carries it privately.
**Source.** `history/specs/2026-10-06-universal-account-design.md:264`
