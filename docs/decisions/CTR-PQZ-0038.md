### CTR-PQZ-0038 — Split randomness and PQZL_SPLIT_ID on opening tokens; PQZL_ID and PQZH_ID move in the same build, by chain reset only
- old: — · status: current · owner: yes · date: 2026-11-13 · normative: contracts/pq-zero-knowledge.md#CTR-PQZ-0038 · superseded-by: —

**Rule.** (Summary; the normative text is [pq-zero-knowledge.md](../contracts/pq-zero-knowledge.md#CTR-PQZ-0038).) Op 1 on an opening token: `v_f` under its own `(r_f, e1_f)` and `u_f`, the legs under `seed_leg`; relation `R_TXS`; a new id per set `PQZL_SPLIT_ID` (label `…/split-v1`) accepting `R_TXS`, burn / refresh and `R_DS` only; `uFrom` in calldata. `PQZL_ID` (`…/v6`, T-36) and `PQZH_ID` (T-35) move too; ids switch by chain reset only until mainnet 22776.
**Status.** SPECIFIED; nothing built. UNAUDITED. Scope: EVM.
**Why.** A credit's seed must go to its reader without revealing the sender's new balance, which a shared `(r, e1)` would; the review fixes T-35 / T-36 change transcripts, hence ids.
**Cost if wrong.** Proof and statement sizes grow by one `u`; a chain that serves an old and a new id side by side would accept proofs of a retired transcript.
**Source.** Owner rulings of 2026-11-13 (listed on CTR-PQZ-0037's Source line), here (7) yes, the PRECOMPILE proofSystemId moves in the same build with T-35 / T-36, and (8) by chain reset, until mainnet; spec `superpowers/specs/2026-11-13-pqz-three-keys.md` K3-0004, K3-0004b.
