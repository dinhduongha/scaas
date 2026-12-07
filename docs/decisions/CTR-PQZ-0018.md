### CTR-PQZ-0018 — Native and WASM prover platforms early
- old: R287 · status: current · owner: yes · date: 2026-10-06 · normative: contracts/pq-zero-knowledge.md#CTR-PQZ-0018 · superseded-by: —

**Why.** Retail provers come early (owner): native x86-64/aarch64, then the WASM prover in the app's Zether worker with a user-run native fallback.
**Cost if wrong.** WASM emulates 64×64→128 multiplication, which may miss phone budgets.
**Source.** `history/specs/2026-10-06-pq-zether-design.md:367`
Change (2026-12-02, core L0 review 2026-12-02; the review table and work order approved by the owner 2026-12-02; M5): the paragraph "`zether-prover` (feature `pq`)" and `pqz-cli`, never built and against ARCH-POS-0013, is replaced by what is built (`pqz-ffi` feature `prove`, `ffi/wasm`, `ffi/wallet-wasm`, `ua-rs`); the old text: `history/2026-12-02-pqz-prover-zether-prover-pq.md`.
