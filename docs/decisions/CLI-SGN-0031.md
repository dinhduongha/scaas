### CLI-SGN-0031 — Key oracle keeps no persistent state
- old: UD:§23.10 · status: current · owner: yes · date: 2026-08-31 · normative: clients/signers-clientkeys.md#CLI-SGN-0031 · superseded-by: —

**Rule.** The key oracle keeps no persistent state.
**Why.** Answering twice for the same proof commitment with two different challenges reveals the secret key at once, and an enclave that persisted its open-commitment table could be rolled back and made to answer again; forgetting everything on restart fails closed. With a sigma protocol the commit picks `k` and the response is `s = k + c·x`; two answers for one `k` give `x = (s₁ − s₂)/(c₁ − c₂)`. So `zk_response(nonce_id, c)` removes `k` from open_nonces (remove, not get) and rejects an unknown or used nonce_id, and after a restart every old nonce_id is unknown. Losing the replay cache on restart is also safe: with deterministic ECDSA nonces (RFC 6979) re-signing the same payload yields the same signature, so the cache only saves a signing. The audit log of who asked to sign what is written outside the enclave through the custody lane, so a restart loses none of it.
**Cost if wrong.** A restart of the oracle lane breaks every proof being built; they are rebuilt at a CPU cost of 30 to 50 ms each, and no signed transaction is lost.
**Source.** [research/_USER-DECISIONS.md](../research/_USER-DECISIONS.md) line 2356.
