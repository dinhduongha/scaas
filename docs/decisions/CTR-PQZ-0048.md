### CTR-PQZ-0048 — `fndsa512-multi`: the parameters are Aerie's, and what the source says is missing
- old: — · status: current · owner: no · date: 2026-12-13 · normative: contracts/pq-zero-knowledge.md#CTR-PQZ-0048 · superseded-by: —

**Rule.** (Summary; normative [pq-zero-knowledge.md](../contracts/pq-zero-knowledge.md#CTR-PQZ-0048).) No parameter is ours: Aerie's Falcon-512 parameter set at the pin, the Akita catalog at its pin, 128-bit knowledge soundness in the classical random-oracle model. The source is a research release with open obligations of its own and no quantum random-oracle claim. The code is built and gated on test chains only; use where value is at stake needs the mainnet bar of CTR-UA-0076.
**Status.** BUILT on branch `fndsa-multi-build` (the vendored trees; upstream's suite on them). UNAUDITED.
**Why.** A report must not overstate what the upstream release claims.
**Cost if wrong.** Value secured by a proof system whose own acceptance criteria are open.
**Source.** [CTR-UA-0076](CTR-UA-0076.md) (the mainnet bar, owner 2026-12-13 and 2026-12-14); [spec](../superpowers/specs/2026-12-13-fndsa-multi-l01.md) §10 item 2. The rule is the spec's (Fable); the owner's rulings it follows are named here and carry `owner: yes` in their own entries.
