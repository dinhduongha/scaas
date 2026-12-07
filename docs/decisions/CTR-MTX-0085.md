### CTR-MTX-0085 — Transfer and payment as data shapes of the one MetaTransaction
- old: — · status: superseded · owner: yes · date: 2026-10-08 · normative: — · superseded-by: CTR-MTX-0015, CTR-MTX-0023

**What it said.** From 2026-10-07 to 2026-10-08 one 11-field `MetaTransaction{from, to, value, data, …}` carried a transfer (`data` empty), a payment (`data = pay(bytes32)`) and self-calls (`to = value = 0`).
