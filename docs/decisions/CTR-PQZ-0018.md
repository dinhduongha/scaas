### CTR-PQZ-0018 — Native and WASM prover platforms early
- old: R287 · status: current · owner: yes · date: 2026-10-06 · normative: contracts/pq-zero-knowledge.md#CTR-PQZ-0018 · superseded-by: —

**Why.** Retail provers come early (owner): native x86-64/aarch64, then the WASM prover in the app's Zether worker with a user-run native fallback.
**Cost if wrong.** WASM emulates 64×64→128 multiplication, which may miss phone budgets.
**Source.** `history/specs/2026-10-06-pq-zether-design.md:367`
